#ifndef FLUSH_RELOAD_H
#define FLUSH_RELOAD_H

#include <stdint.h>

#define CACHE_LINE_SIZE 64

// Flush+Reload primitives (Yarom and Falkner, USENIX Security 2014).
//
//   flush:  clflush removes the line from every cache level
//   wait:   let the victim run
//   reload: time one access to the line; fast means somebody (the victim)
//           brought it back into the cache in the meantime
//
// This only works on memory that is physically shared with the victim,
// here the read-only pages of the AES shared library.

void fr_flush(const void *addr);

// Cycles needed for one load from addr
uint64_t fr_probe(const void *addr);

typedef struct {
    uint64_t hit_median;     // line cached by another core
    uint64_t miss_median;    // line flushed, comes from memory
    uint64_t threshold;      // probe time below this counts as a hit
} fr_calibration;

// Measures hit and miss times on this machine. The "hit" case is measured
// with a helper thread on another CPU that touches the line, because that
// is what the victim does in the real attack.
int fr_calibrate(fr_calibration *cal, int helper_cpu);

#endif
