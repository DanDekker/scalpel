/* First-party analytic coverage integration. */
#include <stdbool.h>
#include "coverage.h"
#include <limits.h>
#include <math.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

unsigned coverage_alpha(double coverage)
{
    if(!(coverage>0)) return 0;
    if(coverage>=1) return 255;
    double value=coverage*255; const double half=floor(value)+.5;
    if(fabs(value-half)<1e-9) value=half;
    return (unsigned)floor(value+.5);
}
static bool reserve(CoverageWork *w,void **array,size_t *capacity,size_t count,size_t size)
{
    if (count<=*capacity) return true;
    if (w->fixed) return false;
    size_t n=*capacity?*capacity:32;
    while (n<count) { if (n>SIZE_MAX/2) { n=count; break; } n*=2; }
    if (n>SIZE_MAX/size) return false;
    void *p=realloc(*array,n*size); if (!p) return false; *array=p; *capacity=n; return true;
}
static int number_compare(const void *a,const void *b) { const double x=*(const double *)a,y=*(const double *)b; return x<y?-1:x>y?1:0; }
static int crossing_compare(const void *a,const void *b) { const double x=((const CoverageCrossing *)a)->x,y=((const CoverageCrossing *)b)->x; return x<y?-1:x>y?1:0; }
struct CoverageStart { double low,high; size_t index; };
static int start_compare(const void *a,const void *b)
{
    const CoverageStart *x=a,*y=b; return x->low<y->low?-1:x->low>y->low?1:(x->index>y->index)-(x->index<y->index);
}
static int index_compare(const void *a,const void *b)
{
    const size_t x=*(const size_t *)a,y=*(const size_t *)b; return (x>y)-(x<y);
}
static void index_sort(size_t *indices,size_t count)
{
    if (count>64) { qsort(indices,count,sizeof(*indices),index_compare); return; }
    for (size_t i=1;i<count;++i) { const size_t value=indices[i]; size_t j=i;
        while (j&&indices[j-1]>value) { indices[j]=indices[j-1]; --j; } indices[j]=value;
    }
}
static void cut_sort(double *cuts,size_t count)
{
    /* Small row partitions avoid indirect comparisons and general-purpose
     * sort setup. Bound insertion sorting so dense paths remain O(n log n). */
    if (count>64) { qsort(cuts,count,sizeof(*cuts),number_compare); return; }
    for (size_t i=1;i<count;++i) {
        const double value=cuts[i]; size_t j=i;
        while (j&&cuts[j-1]>value) { cuts[j]=cuts[j-1]; --j; }
        cuts[j]=value;
    }
}
static void crossing_sort(CoverageCrossing *crossings,size_t count)
{
    /* Stroke rows usually have only a handful of crossings. Keep comparisons
     * inline there; retain O(n log n) sorting for complex overlapping paths. */
    if (count>64) { qsort(crossings,count,sizeof(*crossings),crossing_compare); return; }
    for (size_t i=1;i<count;++i) {
        const CoverageCrossing value=crossings[i]; size_t j=i;
        while (j&&crossings[j-1].x>value.x) { crossings[j]=crossings[j-1]; --j; }
        crossings[j]=value;
    }
}
static double edge_x(CoverageEdge e,double y) { return e.x0+(y-e.y0)*(e.x1-e.x0)/(e.y1-e.y0); }
static bool cut(CoverageWork *w,size_t *count,double position,double low,double high)
{
    if (!(position>low&&position<high)||!isfinite(position)) return true;
    if (*count==SIZE_MAX||!reserve(w,(void **)&w->cuts,&w->cut_capacity,*count+1,sizeof(double))) return false;
    w->cuts[(*count)++]=position; return true;
}
/* Store the derivative of a filled span. Its two boundary pixels carry
 * fractional area; all interior pixels share one constant contribution.
 * A single prefix pass resolves every accumulated span at row end. */
static void span_area(double *row,int width,double left,double right,double area)
{
    left=fmax(0,fmin(width,left)); right=fmax(left,fmin(width,right));
    if (right<=left) return;
    const int first=(int)floor(left),last=(int)floor(right);
    if (first==last) {
        const double value=(right-left)*area;
        row[first]+=value; if (first+1<width) row[first+1]-=value;
        return;
    }
    const double head=first+1-left,tail=right-last;
    row[first]+=head*area;
    if (first+1<width) row[first+1]+=(1-head)*area;
    if (last<width) row[last]+=(tail-1)*area;
    if (last+1<width) row[last+1]-=tail*area;
}
bool coverage_integrate(CoverageWork *w,const CoverageEdge *edges,size_t count,int x,int y,int width,int height,double grade,CoverageRow output,void *context)
{
    if (!w||(!edges&&count)||!output||width<0||height<0||x>INT_MAX-width||y>INT_MAX-height||!isfinite(grade)||grade<0) return false;
    if (!width||!height||!count) return true;
    for (size_t i=0;i<count;++i) if (!isfinite(edges[i].x0)||!isfinite(edges[i].y0)||!isfinite(edges[i].x1)||!isfinite(edges[i].y1)) return false;
    if (!reserve(w,(void **)&w->row,&w->row_capacity,(size_t)width,sizeof(double))||
        !reserve(w,(void **)&w->crossings,&w->crossing_capacity,count,sizeof(CoverageCrossing))||
        !reserve(w,(void **)&w->active,&w->active_capacity,count,sizeof(size_t))||
        !reserve(w,(void **)&w->cuts,&w->cut_capacity,2,sizeof(double))) return false;
    /* Retain canonical edge order while admitting edges only when their
     * vertical interval begins. Fixed borrowed work keeps the scan fallback. */
    const bool indexed=!w->fixed&&height>=8&&count>=32&&reserve(w,(void **)&w->starts,&w->start_capacity,count,sizeof(*w->starts));
    size_t starts=0,next=0,retained=0;
    if (indexed) {
        for (size_t i=0;i<count;++i) if (edges[i].y0!=edges[i].y1) {
            const double low=fmin(edges[i].y0,edges[i].y1),high=fmax(edges[i].y0,edges[i].y1);
            if (high>y&&low<(double)y+height) w->starts[starts++]=(CoverageStart){low,high,i};
        }
        qsort(w->starts,starts,sizeof(*w->starts),start_compare);
    }
    for (int row=0;row<height;++row) {
        const double low=(double)y+row,high=low+1; size_t active=0,cuts=2; w->cuts[0]=low; w->cuts[1]=high;
        memset(w->row,0,(size_t)width*sizeof(double));
        if (indexed) {
            for (size_t i=0;i<retained;++i) {
                const size_t at=w->active[i]; if (fmax(edges[at].y0,edges[at].y1)>low) w->active[active++]=at;
            }
            const size_t prior=active;
            while (next<starts&&w->starts[next].low<high) {
                if (w->starts[next].high>low) w->active[active++]=w->starts[next].index;
                ++next;
            }
            if (active>prior) index_sort(w->active,active);
            retained=active;
        }
        const size_t candidates=indexed?active:count;
        for (size_t cursor=0;cursor<candidates;++cursor) {
            const size_t i=indexed?w->active[cursor]:cursor;
            const CoverageEdge e=edges[i]; const double a=fmax(low,fmin(e.y0,e.y1)),b=fmin(high,fmax(e.y0,e.y1));
            if (b<=a) continue;
            if (!indexed) w->active[active++]=i;
            if (!cut(w,&cuts,a,low,high)||!cut(w,&cuts,b,low,high)) return false;
            if (e.x0==e.x1) continue;
            const double first=edge_x(e,a),last=edge_x(e,b);
            const int lo=(int)fmax(x,fmin((double)x+width,ceil(fmin(first,last)-grade))),hi=(int)fmax(lo,fmin((double)x+width,floor(fmax(first,last)+grade)));
            for (int64_t column=lo;column<=hi;++column) for (unsigned side=0;side<(grade>0?2u:1u);++side) {
                const double boundary=(double)column+(side?grade:-grade);
                const double crossing=e.y0+(boundary-e.x0)*(e.y1-e.y0)/(e.x1-e.x0);
                if (!cut(w,&cuts,crossing,a,b)) return false;
            }
        }
        for (size_t i=0;i<active;++i) for (size_t j=0;j<i;++j) {
            const CoverageEdge a=edges[w->active[i]],b=edges[w->active[j]];
            const double start=fmax(low,fmax(fmin(a.y0,a.y1),fmin(b.y0,b.y1))),end=fmin(high,fmin(fmax(a.y0,a.y1),fmax(b.y0,b.y1)));
            /* Sharing a pixel row does not mean sharing a vertical interval.
             * Short arc edges often occupy disjoint fractions of that row. */
            if (end<=start) continue;
            /* Disjoint horizontal bounds cannot contain an intersection.
             * Reject before slope division; common for opposite contour sides. */
            if (fmax(a.x0,a.x1)<fmin(b.x0,b.x1)||fmax(b.x0,b.x1)<fmin(a.x0,a.x1)) continue;
            const double slope_a=(a.x1-a.x0)/(a.y1-a.y0),slope_b=(b.x1-b.x0)/(b.y1-b.y0),difference=slope_a-slope_b;
            if (difference==0) continue;
            const double yy=((b.x0+(low-b.y0)*slope_b)-(a.x0+(low-a.y0)*slope_a))/difference+low;
            const double xx=edge_x(a,yy);
            if (xx>=x-grade&&xx<=x+width+grade&&!cut(w,&cuts,yy,start,end)) return false;
        }
        cut_sort(w->cuts,cuts);
        /* Simple rows benefit from the original vectorizable positive-area
         * loop. Deferred spans amortize their prefix pass only when there
         * are enough subdivisions to revisit interior pixels repeatedly. */
        const bool deferred=cuts>4;
        for (size_t interval=1;interval<cuts;++interval) {
            const double a=w->cuts[interval-1],b=w->cuts[interval],scan=a+(b-a)/2; if (b<=a) continue;
            size_t crossings=0;
            for (size_t i=0;i<active;++i) {
                const CoverageEdge e=edges[w->active[i]];
                if (scan<fmin(e.y0,e.y1)||scan>=fmax(e.y0,e.y1)) continue;
                w->crossings[crossings++]=(CoverageCrossing){edge_x(e,scan),e.y1>e.y0?1:-1};
            }
            crossing_sort(w->crossings,crossings);
            int64_t winding=0; double begin=0;
            for (size_t i=0;i<crossings;++i) {
                const int64_t before=winding; winding+=w->crossings[i].winding;
                if (!before&&winding) begin=w->crossings[i].x-grade;
                else if (before&&!winding) {
                    const double end=w->crossings[i].x+grade;
                    if (deferred) span_area(w->row,width,begin-x,end-x,b-a);
                    else {
                        const int lo=(int)fmax(0,fmin(width,floor(begin-x))),hi=(int)fmax(lo,fmin(width,ceil(end-x)));
                        for (int col=lo;col<hi;++col)
                            w->row[col]+=fmax(0,fmin(end,(double)x+col+1)-fmax(begin,(double)x+col))*(b-a);
                    }
                }
            }
        }
        if (deferred) {
            double area=0;
            for (int col=0;col<width;++col) { area+=w->row[col]; w->row[col]=fmax(0,fmin(1,area)); }
        } else for (int col=0;col<width;++col) w->row[col]=fmax(0,fmin(1,w->row[col]));
        output(context,x,y+row,w->row,(size_t)width);
    }
    return true;
}
void coverage_free(CoverageWork *w)
{
    if (!w) return;
    if (!w->fixed) { free(w->crossings); free(w->cuts); free(w->row); free(w->active); free(w->starts); }
    *w=(CoverageWork){0};
}

void coverage_attach(CoverageWork *w, const CoverageStatic *bufs)
{
    coverage_free(w);
    w->crossings=bufs->crossings; w->crossing_capacity=bufs->crossing_capacity;
    w->cuts=bufs->cuts; w->cut_capacity=bufs->cut_capacity;
    w->row=bufs->row; w->row_capacity=bufs->row_capacity;
    w->active=bufs->active; w->active_capacity=bufs->active_capacity;
    w->fixed=true;
}
