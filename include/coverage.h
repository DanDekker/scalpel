#ifndef APP_SHELL_COVERAGE_H
#define APP_SHELL_COVERAGE_H
#include <stdbool.h>
#include <stddef.h>

typedef struct { double x0,y0,x1,y1; } CoverageEdge;
typedef struct { double x; int winding; } CoverageCrossing;
typedef struct CoverageStart CoverageStart;
typedef struct {
    CoverageCrossing *crossings;
    double *cuts, *row;
    size_t *active;
    size_t crossing_capacity, cut_capacity, row_capacity, active_capacity;
    CoverageStart *starts;
    size_t start_capacity;
    /* Borrowed work arrays never grow: integration that exceeds them fails
     * closed (returns false) instead of allocating. */
    bool fixed;
} CoverageWork;
typedef void (*CoverageRow)(void *context,int x,int y,const double *coverage,size_t length);

/* Analytic area integration of linear edges with nonzero winding. Partition
 * each row at endpoints, integer-pixel crossings and edge intersections. The
 * remaining horizontal-span functions are linear, so midpoint integration is
 * exact up to floating-point arithmetic. No fixed supersampling lattice. */
bool coverage_integrate(CoverageWork *work,const CoverageEdge *edges,size_t count,
                        int x,int y,int width,int height,double grade,
                        CoverageRow output,void *context);
/* Round to 8-bit coverage. Values within 1e-9 of a half step in the 0..255
 * range use the exact tie, preventing floating accumulation from changing
 * a pixel's rounding when a caller clips the same analytic path. */
unsigned coverage_alpha(double coverage);
void coverage_free(CoverageWork *work);
typedef struct {
    CoverageCrossing *crossings; size_t crossing_capacity;
    double *cuts; size_t cut_capacity;
    double *row; size_t row_capacity;
    size_t *active; size_t active_capacity;
} CoverageStatic;
/* Borrow caller-owned work arrays. coverage_free releases the borrow
 * without freeing the storage. All arrays must be non-null. */
void coverage_attach(CoverageWork *work, const CoverageStatic *bufs);
#endif
