/*
 * test_overflow_guards.c
 *
 * Regression tests for the allocation-size overflow guards added to
 * server/util.c (escape helpers + ap_make_full_path).
 *
 * SCOPE / HONESTY NOTE
 * --------------------
 * This test does NOT link against APR or call the real ap_escape_* functions
 * (that requires a full httpd build with apr.h/apr_pools, which is not
 * available in this environment). Instead it validates the *predicate logic*
 * of each guard: the exact boundary expression copied verbatim from
 * server/util.c, paired with the exact allocation expression that follows it.
 *
 * Ground truth for "does this allocation overflow?" is computed in 128-bit
 * (unsigned __int128), which cannot wrap for any 64-bit input. We then assert:
 *
 *   (1) SAFETY   - for every length the guard ACCEPTS, the real (apr_size_t)
 *                  allocation expression does not exceed SIZE_MAX, i.e. it
 *                  cannot wrap. This is the security property the patch exists
 *                  to guarantee.
 *
 *   (2) TIGHTNESS- the boundary is exact: the largest accepted length still
 *                  fits, and exactly one past it would overflow (so the guard
 *                  is neither unsafe nor needlessly restrictive).
 *
 * Tested values include the boundary itself, boundary +/- 1, and the
 * reviewer-requested SIZE_MAX, SIZE_MAX/2, SIZE_MAX/3.
 *
 * Build & run:
 *     gcc -Wall -Wextra -O2 test_overflow_guards.c -o test_overflow_guards
 *     ./test_overflow_guards
 */

#include <stdio.h>
#include <stdint.h>
#include <stddef.h>

/* Mirror httpd's apr_size_t / APR_SIZE_MAX on a 64-bit build. */
typedef size_t apr_size_t;
#define APR_SIZE_MAX SIZE_MAX

typedef unsigned __int128 u128;

static int failures = 0;
static int checks   = 0;

static void ok(int cond, const char *what, apr_size_t arg)
{
    checks++;
    if (!cond) {
        failures++;
        printf("  FAIL: %-58s (len/arg=%llu)\n", what, (unsigned long long)arg);
    }
}

/*
 * Generic single-argument guard tester.
 *
 *   reject(len)   -> nonzero if the guard rejects this length
 *   alloc128(len) -> the allocation size computed without wrapping (128-bit)
 *   threshold     -> the largest length the guard should ACCEPT
 *
 * Verifies safety + tightness around the threshold and at the named extremes.
 */
static void check_guard(const char *name,
                        int (*reject)(apr_size_t),
                        u128 (*alloc128)(apr_size_t),
                        apr_size_t threshold)
{
    apr_size_t i;
    apr_size_t pts[8];
    int n = 0;

    printf("[%s]  threshold(max accepted len)=%llu\n", name, (unsigned long long)threshold);

    /* Boundary neighbourhood. */
    if (threshold > 0) pts[n++] = threshold - 1;
    pts[n++] = threshold;
    if (threshold < APR_SIZE_MAX) pts[n++] = threshold + 1;

    /* Reviewer-requested extremes. */
    pts[n++] = APR_SIZE_MAX;
    pts[n++] = APR_SIZE_MAX / 2;
    pts[n++] = APR_SIZE_MAX / 3;
    pts[n++] = 0;
    pts[n++] = 1;

    for (i = 0; i < (apr_size_t)n; i++) {
        apr_size_t len = pts[i];
        int rejected   = reject(len) != 0;

        if (!rejected) {
            /* SAFETY: an accepted length must not overflow the allocation. */
            ok(alloc128(len) <= (u128)APR_SIZE_MAX,
               "accepted length does not overflow allocation", len);
        } else {
            /* Sanity: a rejected length is one that genuinely would overflow,
             * OR is past the documented threshold (defensive). We assert the
             * stronger, useful direction below via tightness. */
        }
    }

    /* TIGHTNESS at the exact boundary. */
    ok(reject(threshold) == 0,
       "threshold length is accepted", threshold);
    ok(alloc128(threshold) <= (u128)APR_SIZE_MAX,
       "threshold allocation fits in SIZE_MAX", threshold);

    if (threshold < APR_SIZE_MAX) {
        ok(reject(threshold + 1) != 0,
           "threshold+1 length is rejected", threshold + 1);
        ok(alloc128(threshold + 1) > (u128)APR_SIZE_MAX,
           "threshold+1 allocation WOULD overflow (guard is necessary)",
           threshold + 1);
    }
}

/* ---- ap_escape_shell_cmd: guard len > (M-1)/2 ; alloc 2*len + 1 ---- */
static int  scmd_reject(apr_size_t len)  { return len > (APR_SIZE_MAX - 1) / 2; }
static u128 scmd_alloc(apr_size_t len)   { return (u128)2 * len + 1; }

/* ---- ap_escape_path_segment / ap_escape_urlencoded:
 *      guard len > (M-1)/3 ; alloc 3*len + 1 ---- */
static int  seg_reject(apr_size_t len)   { return len > (APR_SIZE_MAX - 1) / 3; }
static u128 seg_alloc(apr_size_t len)    { return (u128)3 * len + 1; }

/* ---- ap_os_escape_path: guard len > (M-4)/3 ; alloc 3*len + 4 ---- */
static int  ose_reject(apr_size_t len)   { return len > (APR_SIZE_MAX - 4) / 3; }
static u128 ose_alloc(apr_size_t len)    { return (u128)3 * len + 4; }

/* ---- ap_escape_logitem: guard escapes > (M-length)/3 ; alloc length+3*escapes
 *      Tested with a fixed representative length; escapes is the variable. ---- */
#define LOGITEM_LEN ((apr_size_t)1024)
static int  logi_reject(apr_size_t escapes) {
    return escapes > (APR_SIZE_MAX - LOGITEM_LEN) / 3;
}
static u128 logi_alloc(apr_size_t escapes)  {
    return (u128)LOGITEM_LEN + (u128)3 * escapes;
}

/* ---- ap_make_full_path: guard len1 > M - len2 - 3 ; alloc len1+len2+3
 *      Tested with a fixed len2; len1 is the variable. ---- */
#define FULLPATH_LEN2 ((apr_size_t)256)
static int  fp_reject(apr_size_t len1) {
    return len1 > APR_SIZE_MAX - FULLPATH_LEN2 - 3;
}
static u128 fp_alloc(apr_size_t len1)  {
    return (u128)len1 + (u128)FULLPATH_LEN2 + 3;
}

int main(void)
{
    printf("=== Allocation-size overflow guard regression tests ===\n");
    printf("APR_SIZE_MAX = %llu (assuming 64-bit apr_size_t)\n\n", (unsigned long long)APR_SIZE_MAX);

    check_guard("ap_escape_shell_cmd  (2*len+1)",
                scmd_reject, scmd_alloc, (APR_SIZE_MAX - 1) / 2);

    check_guard("ap_escape_path_segment (3*len+1)",
                seg_reject, seg_alloc, (APR_SIZE_MAX - 1) / 3);

    check_guard("ap_escape_urlencoded (3*len+1)",
                seg_reject, seg_alloc, (APR_SIZE_MAX - 1) / 3);

    check_guard("ap_os_escape_path    (3*len+4)",
                ose_reject, ose_alloc, (APR_SIZE_MAX - 4) / 3);

    check_guard("ap_escape_logitem    (len+3*esc)",
                logi_reject, logi_alloc, (APR_SIZE_MAX - LOGITEM_LEN) / 3);

    check_guard("ap_make_full_path    (l1+l2+3)",
                fp_reject, fp_alloc, APR_SIZE_MAX - FULLPATH_LEN2 - 3);

    printf("\n=== Summary ===\n");
    printf("Checks run : %d\n", checks);
    printf("Failures   : %d\n", failures);
    if (failures == 0) {
        printf("RESULT     : PASS - every guard is both SAFE and TIGHT.\n");
        return 0;
    }
    printf("RESULT     : FAIL\n");
    return 1;
}
