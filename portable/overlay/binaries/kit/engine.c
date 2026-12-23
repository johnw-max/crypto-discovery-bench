#include <stdint.h>

#ifndef BENCH_VERSION
#error BENCH_VERSION is required
#endif

__attribute__((visibility("default"))) uint32_t bench_version(void) {
    return BENCH_VERSION;
}

__attribute__((visibility("default"))) uint32_t bench_apply(
    uint32_t mode, const int32_t *values, uint32_t length, int64_t *output
) {
    if (!values || !output || length == 0 || length > 1024 || mode < 1 || mode > 5) {
        return 2;
    }
    int64_t result = 0;
    int32_t lower = values[0];
    int32_t upper = values[0];
    for (uint32_t i = 0; i < length; i++) {
        int32_t value = values[i];
        switch (mode) {
            case 1: /* gross positive units -> net signed units */
                if (BENCH_VERSION == 2 || value > 0) result += value;
                break;
            case 2: { /* adjacent segments -> globally distinct identifiers */
                uint32_t first = BENCH_VERSION == 1 && i > 0 ? i - 1 : 0;
                int unseen = 1;
                for (uint32_t prior = first; prior < i; prior++) {
                    if (values[prior] == value) { unseen = 0; break; }
                }
                result += unseen;
                break;
            }
            case 3: { /* upward gaps -> bidirectional discontinuities */
                int64_t distance = i == 0 ? 0 : (int64_t)value - values[i - 1];
                if (BENCH_VERSION == 2 && distance < 0) distance = -distance;
                if (distance > 1) result += distance - 1;
                break;
            }
            case 4: /* upper watermark -> observed spread */
                if (value < lower) lower = value;
                if (value > upper) upper = value;
                break;
            case 5: /* set indicator count -> one-based occurrence position sum */
                if (value != 0) result += BENCH_VERSION == 1 ? 1 : i + 1;
                break;
        }
    }
    if (mode == 4) result = BENCH_VERSION == 1 ? upper : (int64_t)upper - lower;
    *output = result;
    return 0;
}
