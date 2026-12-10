/*
 * ov_scan: count copies of a marker in this process's readable memory
 * (Linux: /proc/self/maps and /proc/self/mem). M4 memory-scan test helper.
 *
 * INV is the marker with every byte inverted (~b), so the caller never
 * holds the marker itself and can't find its own copy. Returns the number
 * of matches, or -1 if the maps can't be read.
 */
#ifndef OV_SCAN_H
#define OV_SCAN_H
#include <stddef.h>
long ov_scan(const unsigned char *inv, size_t n);
#endif
