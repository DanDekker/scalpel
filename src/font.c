/* First-party outline flatten + coverage glyph cache.
   Single-threaded UI: plain generation counter, no atomics. */
#include <stddef.h>
#include <stdbool.h>
#include <stdio.h>
#include "font.h"
#include <limits.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>

struct FontGlyph {
    uint16_t id;
    uint32_t size;
    unsigned char phase_x, phase_y, shear;
    bool grade,reflected;
    uint64_t used;
    int x, y, width, height;
    unsigned char *alpha;
    FontComponent *components;
    size_t component_count;
    uint64_t composition;
};
typedef FontPoint Point;
typedef FontOutline Outline;
typedef struct { CoverageEdge *edges; size_t count, capacity; } Edges;

static bool fail(char error[256],const char *reason) { if (error) (void)snprintf(error,256,"Font: %s",reason?reason:"?"); return false; }
bool font_decode(FontFace *face,const void *bytes,size_t length,char error[256])
{
    if (!face||!bytes) return fail(error,"no face or blob");
    if (length==SIZE_MAX) return fail(error,"input allocation size overflow");
    FontFace f={0};
    if (!fnt1_decode(&f.fnt1,bytes,length,error)) return false;
    f.bytes.data=malloc(length+1);
    if (!f.bytes.data) { fnt1_free(&f.fnt1); return fail(error,"input allocation failed"); }
    memcpy(f.bytes.data,bytes,length); f.bytes.data[length]=0; f.bytes.len=length; f.bytes.capacity=length+1;
    f.units=1000; f.glyphs=f.fnt1.nglyphs;
    f.ascent=f.fnt1.ascent; f.descent=f.fnt1.descent;
    f.cache_limit=FONT_CACHE_MAX_GLYPHS; f.cache_byte_limit=FONT_CACHE_MAX_BYTES;
    /* Single-threaded UI: plain counter, no atomics. */
    static uint64_t generations;
    f.generation=++generations;
    font_free(face); *face=f; return true;
}
void font_free(FontFace *f)
{
    if (!f) return;
    for (size_t i=0;i<f->count;++i) { free(f->cache[i].alpha); free(f->cache[i].components); }
    free(f->cache); free(f->cache_index); coverage_free(&f->coverage); buffer_free(&f->bytes); fnt1_free(&f->fnt1); *f=(FontFace){0};
}
uint16_t font_map(const FontFace *f,uint32_t scalar)
{
    if (!f||!f->bytes.data||scalar>0x10ffff||(scalar>=0xd800&&scalar<=0xdfff)) return 0;
    return fnt1_map(&f->fnt1,scalar);
}
double font_advance(const FontFace *f,uint16_t glyph,double em)
{
    if (!f||!f->bytes.data||glyph>=f->glyphs||!isfinite(em)||em<=0) return 0;
    return fnt1_advance(&f->fnt1,glyph,em);
}
double font_kerning(const FontFace *f,uint16_t left,uint16_t right,double em)
{
    if (!f||!f->bytes.data||left>=f->glyphs||right>=f->glyphs||!isfinite(em)||em<=0) return 0;
    return fnt1_kerning(&f->fnt1,left,right,em);
}
static bool grow(void **array,size_t *capacity,size_t count,size_t size)
{
    if (!size) return false;
    if (count<=*capacity) return true;
    size_t n=*capacity?*capacity:32; while (n<count) { if (n>SIZE_MAX/2) { n=count; break; } n*=2; }
    if (n>SIZE_MAX/size) return false;
    void *p=realloc(*array,n*size); if (!p) return false; *array=p; *capacity=n; return true;
}
static bool outline(const FontFace *f,unsigned id,Outline *o,char error[256])
{
    if (id>=f->fnt1.nglyphs) return fail(error,"glyph outside owned face");
    const Fnt1Glyph *g=&f->fnt1.glyphs[id];
    if (!g->npoints) return true;
    if (g->npoints>65535-o->count||!grow((void **)&o->points,&o->capacity,o->count+g->npoints,sizeof(Point))||!grow((void **)&o->ends,&o->end_capacity,o->contours+g->contours,sizeof(size_t))) return fail(error,"outline allocation or point count failed");
    const size_t base=o->count;
    for (uint16_t c=0;c<g->contours;++c) o->ends[o->contours++]=base+g->ends[c];
    for (uint16_t i=0;i<g->npoints;++i)
        o->points[base+i]=(Point){g->points[i].x,g->points[i].y,(g->points[i].flags&1)!=0,(g->points[i].flags&2)!=0};
    o->count+=g->npoints; return true;
}
static bool edge(Edges *e,RasterPoint a,RasterPoint b)
{
    if (a.x==b.x&&a.y==b.y) return true;
    if (!grow((void **)&e->edges,&e->capacity,e->count+1,sizeof(CoverageEdge))) return false;
    e->edges[e->count++]=(CoverageEdge){a.x,a.y,b.x,b.y}; return true;
}
static bool quadratic(Edges *e,RasterPoint a,RasterPoint control,RasterPoint b,unsigned depth)
{
    const double dx=a.x-2*control.x+b.x,dy=a.y-2*control.y+b.y;
    if (!depth||dx*dx+dy*dy<=1.0/65536) return edge(e,a,b);
    const RasterPoint first={(a.x+control.x)/2,(a.y+control.y)/2},second={(control.x+b.x)/2,(control.y+b.y)/2},mid={(first.x+second.x)/2,(first.y+second.y)/2};
    return quadratic(e,a,first,mid,depth-1)&&quadratic(e,mid,second,b,depth-1);
}
/* Cubic flatness: both controls within 1/256 px of the chord, tested via
 * squared cross products (division-free). Degenerate chords fall back to
 * endpoint distance. Same tolerance class as the quadratic path. */
static bool cubic_flat(RasterPoint a,RasterPoint c1,RasterPoint c2,RasterPoint b)
{
    const double dx=b.x-a.x,dy=b.y-a.y,len2=dx*dx+dy*dy;
    if (!(len2>0)) {
        const double d1x=c1.x-a.x,d1y=c1.y-a.y,d2x=c2.x-a.x,d2y=c2.y-a.y;
        return d1x*d1x+d1y*d1y<=1.0/65536&&d2x*d2x+d2y*d2y<=1.0/65536;
    }
    const double t1=(c1.x-a.x)*dy-(c1.y-a.y)*dx,t2=(c2.x-a.x)*dy-(c2.y-a.y)*dx;
    /* Distance to the infinite chord line alone misses collinear curves
     * that turn back beyond an endpoint. Preserve those excursions when
     * flattening editable outlines for transforms, strokes and particles. */
    const double p1=(c1.x-a.x)*dx+(c1.y-a.y)*dy,p2=(c2.x-a.x)*dx+(c2.y-a.y)*dy;
    if (p1<0||p1>len2||p2<0||p2>len2) return false;
    return t1*t1<=len2/65536&&t2*t2<=len2/65536;
}
static bool cubic(Edges *e,RasterPoint a,RasterPoint c1,RasterPoint c2,RasterPoint b,unsigned depth)
{
    if (!depth||cubic_flat(a,c1,c2,b)) return edge(e,a,b);
    const RasterPoint ab={a.x+(c1.x-a.x)/2,a.y+(c1.y-a.y)/2},bc={c1.x+(c2.x-c1.x)/2,c1.y+(c2.y-c1.y)/2},cd={c2.x+(b.x-c2.x)/2,c2.y+(b.y-c2.y)/2};
    const RasterPoint abc={ab.x+(bc.x-ab.x)/2,ab.y+(bc.y-ab.y)/2},bcd={bc.x+(cd.x-bc.x)/2,bc.y+(cd.y-bc.y)/2};
    const RasterPoint mid={abc.x+(bcd.x-abc.x)/2,abc.y+(bcd.y-abc.y)/2};
    return cubic(e,a,ab,abc,mid,depth-1)&&cubic(e,mid,bcd,cd,b,depth-1);
}
static RasterPoint position(Point p,double scale,double dx,double dy,double shear) { return (RasterPoint){p.x*scale+dx+shear*p.y*scale,-p.y*scale+dy}; }
static bool flatten(const Outline *o,Edges *e,double scale,double dx,double dy,double shear)
{
    size_t start=0;
    for (size_t contour=0;contour<o->contours;++contour) {
        const size_t end=o->ends[contour],count=end-start+1; const Point first=o->points[start],last=o->points[end];
        Point beginning=first; size_t used=0;
        if (first.on) used=1;
        else if (first.cubic) return false; /* cubic contours start on-curve */
        else if (last.on) beginning=last; else beginning=(Point){(first.x+last.x)/2,(first.y+last.y)/2,true,false};
        RasterPoint current=position(beginning,scale,dx,dy,shear); const RasterPoint initial=current;
        while (used<count) {
            const Point p=o->points[start+used];
            if (p.on) { const RasterPoint next=position(p,scale,dx,dy,shear); if (!edge(e,current,next)) return false; current=next; ++used; }
            else if (p.cubic) {
                /* Explicit spans only: on, cubic, cubic, on. No wraparound,
                 * no implied midpoints; malformed spans fail the contour. */
                if (used+2>=count) return false;
                const Point q=o->points[start+used+1],t=o->points[start+used+2];
                if (q.on||!q.cubic||!t.on||t.cubic) return false;
                if (!cubic(e,current,position(p,scale,dx,dy,shear),position(q,scale,dx,dy,shear),position(t,scale,dx,dy,shear),32)) return false;
                current=position(t,scale,dx,dy,shear); used+=3;
            }
            else {
                const Point next=o->points[start+(used+1)%count]; Point target=next;
                if (!next.on) target=(Point){(p.x+next.x)/2,(p.y+next.y)/2,true,false};
                const RasterPoint point=position(target,scale,dx,dy,shear);
                if (!quadratic(e,current,position(p,scale,dx,dy,shear),point,32)) return false; current=point; used+=next.on?2:1;
            }
        }
        if (!edge(e,current,initial)) return false; start=end+1;
    }
    return true;
}
static void glyph_row(void *context,int x,int y,const double *alpha,size_t length)
{
    FontGlyph *g=context;
    for (size_t i=0;i<length;++i) g->alpha[(size_t)(y-g->y)*g->width+(size_t)(x-g->x)+i]=(unsigned char)coverage_alpha(alpha[i]);
}
static bool coverage(FontFace *face,FontGlyph *g,const Edges *e,double grade,size_t byte_limit,char error[256])
{
    if (!e->count) return true;
    double left=e->edges[0].x0,right=left,top=e->edges[0].y0,bottom=top;
    for (size_t i=0;i<e->count;++i) {
        const CoverageEdge edge=e->edges[i]; left=fmin(left,fmin(edge.x0,edge.x1)); right=fmax(right,fmax(edge.x0,edge.x1)); top=fmin(top,fmin(edge.y0,edge.y1)); bottom=fmax(bottom,fmax(edge.y0,edge.y1));
    }
    left=floor(left-grade); right=ceil(right+grade); top=floor(top); bottom=ceil(bottom);
    if (left<INT_MIN||top<INT_MIN||right>INT_MAX||bottom>INT_MAX||right-left>INT_MAX||bottom-top>INT_MAX) return fail(error,"glyph coverage bounds overflow");
    g->x=(int)left; g->y=(int)top; g->width=(int)(right-left); g->height=(int)(bottom-top);
    /* Empty coverage keeps a null mask with zero extent. font_paint treats
     * a null mask as a no-op; the cache accounts only descriptor bytes. */
    if (!g->width||!g->height) return true;
    if ((size_t)g->width>SIZE_MAX/(size_t)g->height) return fail(error,"glyph coverage size overflow");
    const size_t bytes=(size_t)g->width*g->height;
    if (bytes>byte_limit) return fail(error,"glyph exceeds coverage cache byte budget");
    g->alpha=calloc(bytes,1);
    if (!g->alpha) return fail(error,"glyph coverage allocation failed");
    return coverage_integrate(&face->coverage,e->edges,e->count,g->x,g->y,g->width,g->height,grade,glyph_row,g)?true:fail(error,"area integration failed");
}
static size_t cache_hash(uint16_t glyph,uint32_t size,unsigned x,unsigned y,bool grade,unsigned shear,bool reflected,uint64_t composition)
{
    uint64_t key=((uint64_t)size<<31)^((uint64_t)glyph<<15)^((uint64_t)shear<<17)^((uint64_t)x<<8)^((uint64_t)y<<1)^grade;
    key^=composition^((uint64_t)reflected<<63);
    key^=key>>30; key*=UINT64_C(0xbf58476d1ce4e5b9); key^=key>>27; key*=UINT64_C(0x94d049bb133111eb); key^=key>>31;
    return (size_t)key;
}
static bool cache_reserve(FontFace *f)
{
    if (f->count+1<f->index_capacity/2) return true;
    if (f->index_capacity>SIZE_MAX/2/sizeof(size_t)) return false;
    const size_t capacity=f->index_capacity?f->index_capacity*2:256;
    size_t *index=calloc(capacity,sizeof(*index)); if (!index) return false;
    for (size_t i=0;i<f->count;++i) {
        const FontGlyph *g=&f->cache[i]; size_t slot=cache_hash(g->id,g->size,g->phase_x,g->phase_y,g->grade,g->shear,g->reflected,g->composition)&(capacity-1);
        while (index[slot]) slot=(slot+1)&(capacity-1); index[slot]=i+1;
    }
    free(f->cache_index); f->cache_index=index; f->index_capacity=capacity; return true;
}
static void cache_trim(FontFace *f,size_t entries,size_t bytes)
{
    /* Bounded linear LRU: at most FONT_CACHE_MAX_GLYPHS entries, so the
     * oldest scan is O(4096) per eviction and typically trims 0-1 entries
     * per miss. An explicit heap would add ordering state for no
     * measurable win on this bounded cache. */
    bool changed=false;
    while (f->count&&(f->count>entries||f->cache_bytes>bytes)) {
        size_t oldest=0;
        for (size_t i=1;i<f->count;++i) if (f->cache[i].used<f->cache[oldest].used) oldest=i;
        FontGlyph *g=&f->cache[oldest];
        f->cache_bytes-=(size_t)g->width*g->height+g->component_count*sizeof(*g->components);
        free(g->alpha); free(g->components); f->cache[oldest]=f->cache[--f->count];
        ++f->cache_evictions; changed=true;
    }
    if (!changed||!f->index_capacity) return;
    memset(f->cache_index,0,f->index_capacity*sizeof(*f->cache_index));
    for (size_t i=0;i<f->count;++i) {
        const FontGlyph *g=&f->cache[i];
        size_t slot=cache_hash(g->id,g->size,g->phase_x,g->phase_y,g->grade,g->shear,g->reflected,g->composition)&(f->index_capacity-1);
        while (f->cache_index[slot]) slot=(slot+1)&(f->index_capacity-1);
        f->cache_index[slot]=i+1;
    }
}
bool font_cache_set_limits(FontFace *f,size_t glyphs,size_t bytes,char error[256])
{
    if (!f||!f->bytes.data||!glyphs||glyphs>FONT_CACHE_MAX_GLYPHS||!bytes||bytes>FONT_CACHE_MAX_BYTES)
        return fail(error,"invalid coverage cache limits");
    cache_trim(f,glyphs,bytes); f->cache_limit=glyphs; f->cache_byte_limit=bytes; return true;
}
static double component_scale(FontComponent c) { return c.sx==0?1:c.sx; }
static double component_scale_y(FontComponent c) { return c.sy==0?1:c.sy; }
static bool components_equal(const FontGlyph *g,const FontComponent *components,size_t count)
{
    if (g->component_count!=count) return false;
    for (size_t i=0;i<count;++i)
        if (g->components[i].glyph!=components[i].glyph||g->components[i].x!=components[i].x||g->components[i].y!=components[i].y||component_scale(g->components[i])!=component_scale(components[i])||component_scale_y(g->components[i])!=component_scale_y(components[i])) return false;
    return true;
}
static uint64_t component_hash(const FontComponent *components,size_t count)
{
    uint64_t hash=UINT64_C(14695981039346656037);
    for (size_t i=0;i<count;++i) {
        /* Normalize signed zero. Hash named fields, never struct padding;
         * exact field comparison below resolves every hash collision. */
        const double x=components[i].x==0?0:components[i].x,y=components[i].y==0?0:components[i].y;
        const double sx=component_scale(components[i]),sy=component_scale_y(components[i]);
        const unsigned char *px=(const unsigned char *)&x,*py=(const unsigned char *)&y,*ps=(const unsigned char *)&sx,*pt=(const unsigned char *)&sy;
        hash=(hash^components[i].glyph)*UINT64_C(1099511628211);
        for (size_t j=0;j<sizeof(double);++j) { hash=(hash^px[j])*UINT64_C(1099511628211); hash=(hash^py[j])*UINT64_C(1099511628211); hash=(hash^ps[j])*UINT64_C(1099511628211); hash=(hash^pt[j])*UINT64_C(1099511628211); }
    }
    return count?(hash?hash:1):0;
}
static bool append_outline(const FontFace *f,uint16_t glyph,FontOutline *out,
    double x,double y,double units,char error[256]);
/* Keep allocation and curve integration out of the hot lookup path. */
static const FontGlyph *prepare_miss(FontFace *f,uint16_t glyph,const FontComponent *components,size_t count,
    uint32_t size,unsigned phase_x,unsigned phase_y,bool grade,unsigned shear,bool reflected,uint64_t composition,char error[256])
{
    if (!cache_reserve(f)) { (void)fail(error,"glyph index allocation failed"); return NULL; }
    const size_t descriptor_bytes=count*sizeof(FontComponent);
    size_t slot=0;
    Outline o={0}; Edges e={0}; FontGlyph g={.id=glyph,.size=size,.phase_x=(unsigned char)phase_x,.phase_y=(unsigned char)phase_y,.shear=(unsigned char)shear,.grade=grade,.reflected=reflected,.composition=composition};
    bool ok=true;
    if (count) {
        g.components=malloc(descriptor_bytes);
        if (!g.components) ok=fail(error,"composition allocation failed");
        else { memcpy(g.components,components,descriptor_bytes); g.component_count=count; }
        /* Keep composites in the same design units as stored glyphs.
         * Normalizing each point and scaling back at projection introduced
         * one-level coverage differences for otherwise identical curves. */
        for (size_t i=0;ok&&i<count;++i) {
            const size_t first=o.count; const double sx=component_scale(components[i]),sy=component_scale_y(components[i]);
            ok=append_outline(f,components[i].glyph,&o,0,0,1,error);
            for(size_t j=first;ok&&j<o.count;++j) {
                o.points[j].x=o.points[j].x*sx+components[i].x*f->units;
                o.points[j].y=o.points[j].y*sy+components[i].y*f->units;
            }
        }
        /* Bound coordinates before recursive curve subdivision. */
        for (size_t i=0;ok&&i<o.count;++i) {
            const RasterPoint p=position(o.points[i],size/(64.0*f->units),phase_x/64.0,phase_y/64.0,shear/64.0);
            if (!isfinite(p.x)||!isfinite(p.y)||fabs(p.x)>INT_MAX/4.0||fabs(p.y)>INT_MAX/4.0) ok=fail(error,"composition bounds overflow");
        }
    } else ok=outline(f,glyph,&o,error);
    if(ok&&reflected) {
        const double advance=font_advance(f,glyph,f->units);
        for(size_t i=0;i<o.count;++i) o.points[i].x=advance-o.points[i].x;
    }
    if (ok&&!flatten(&o,&e,size/(64.0*f->units),phase_x/64.0,phase_y/64.0,shear/64.0)) ok=fail(error,"edge allocation failed");
    /* descriptor_bytes <= cache_byte_limit here: prepare() rejects
     * count > limit/sizeof(FontComponent), so the subtraction cannot wrap. */
    if (ok) ok=coverage(f,&g,&e,grade?.12:0,f->cache_byte_limit-descriptor_bytes,error);
    free(o.points); free(o.ends); free(e.edges);
    if (ok) {
        const size_t bytes=(size_t)g.width*g.height+descriptor_bytes;
        cache_trim(f,f->cache_limit-1,f->cache_byte_limit-bytes);
        slot=cache_hash(glyph,size,phase_x,phase_y,grade,shear,reflected,composition)&(f->index_capacity-1);
        while (f->cache_index[slot]) slot=(slot+1)&(f->index_capacity-1);
    }
    if (ok&&!grow((void **)&f->cache,&f->capacity,f->count+1,sizeof(FontGlyph))) ok=fail(error,"glyph cache allocation failed");
    if (!ok) { free(g.alpha); free(g.components); return NULL; }
    g.used=++f->cache_clock; f->cache_bytes+=(size_t)g.width*g.height+descriptor_bytes;
    f->cache[f->count++]=g; f->cache_index[slot]=f->count; ++f->rasterized; return &f->cache[f->count-1];
}
static const FontGlyph *prepare(FontFace *f,uint16_t glyph,const FontComponent *components,size_t count,double em,unsigned phase_x,unsigned phase_y,bool grade,unsigned shear,bool reflected,char error[256])
{
    /* Phase 64 is the carry case: fractional >= 63.5/64 rounds up to a full
     * pixel (dx == 1.0). It duplicates the phase-0 entry at x+1 in rare
     * cases, which is correct and bounded; normalizing would require the
     * caller's integer origin, which prepare() does not own. */
    if (!f||!f->bytes.data||glyph>=f->glyphs||!isfinite(em)||em<1.0/64||em>UINT32_MAX/64.0||phase_x>64||phase_y>64||shear>64) { (void)fail(error,"invalid glyph request"); return NULL; }
    if ((count&&!components)||count>f->cache_byte_limit/sizeof(FontComponent)) { (void)fail(error,"invalid or oversized glyph composition"); return NULL; }
    size_t points=0;
    for (size_t i=0;i<count;++i) {
        if (components[i].glyph>=f->glyphs||!isfinite(components[i].x)||!isfinite(components[i].y)||!isfinite(components[i].sx)||components[i].sx<0||!isfinite(components[i].sy)||components[i].sy<0) { (void)fail(error,"invalid glyph component"); return NULL; }
        const size_t added=f->fnt1.glyphs[components[i].glyph].npoints;
        if(added>65535-points) { (void)fail(error,"composition point budget exceeded"); return NULL; }
        points+=added;
    }
    const uint64_t composition=count?component_hash(components,count):0;
    const uint32_t size=(uint32_t)llround(em*64);
    if (f->index_capacity) {
        size_t slot=cache_hash(glyph,size,phase_x,phase_y,grade,shear,reflected,composition)&(f->index_capacity-1);
        while (f->cache_index[slot]) {
            FontGlyph *g=&f->cache[f->cache_index[slot]-1];
            if (g->id==glyph&&g->size==size&&g->phase_x==phase_x&&g->phase_y==phase_y&&g->grade==grade&&g->shear==shear&&g->reflected==reflected&&g->composition==composition&&(!count||components_equal(g,components,count))) { ++f->cache_hits; g->used=++f->cache_clock; return g; }
            slot=(slot+1)&(f->index_capacity-1);
        }
    }
    return prepare_miss(f,glyph,components,count,size,phase_x,phase_y,grade,shear,reflected,composition,error);
}
const FontGlyph *font_prepare(FontFace *f,uint16_t glyph,double em,unsigned px,unsigned py,bool grade,unsigned shear,char error[256])
{
    if (px>3||py>3) { (void)fail(error,"invalid quarter-pixel phase"); return NULL; }
    return prepare(f,glyph,NULL,0,em,px*16,py*16,grade,shear,false,error);
}
const FontGlyph *font_prepare_fractional(FontFace *f,uint16_t glyph,double em,double px,double py,bool grade,unsigned shear,char error[256])
{
    if (!isfinite(px)||!isfinite(py)||px<0||py<0||px>=1||py>=1) { (void)fail(error,"invalid fractional-pixel phase"); return NULL; }
    return prepare(f,glyph,NULL,0,em,(unsigned)floor(px*64+.5),(unsigned)floor(py*64+.5),grade,shear,false,error);
}
const FontGlyph *font_prepare_components(FontFace *f,const FontComponent *components,size_t count,double em,double px,double py,bool grade,unsigned shear,char error[256])
{
    if (!components||!count||!isfinite(px)||!isfinite(py)||px<0||py<0||px>=1||py>=1) { (void)fail(error,"invalid composition phase/count"); return NULL; }
    return prepare(f,components[0].glyph,components,count,em,(unsigned)floor(px*64+.5),(unsigned)floor(py*64+.5),grade,shear,false,error);
}
const FontGlyph *font_prepare_reflected(FontFace *f,const FontComponent *components,size_t count,double em,double px,double py,bool grade,unsigned shear,char error[256])
{
    if(!components||!count||!isfinite(px)||!isfinite(py)||px<0||py<0||px>=1||py>=1) { (void)fail(error,"invalid reflection phase/count"); return NULL; }
    const uint16_t glyph=components[0].glyph;
    if(count==1&&components[0].x==0&&components[0].y==0&&component_scale(components[0])==1&&component_scale_y(components[0])==1) { components=NULL; count=0; }
    return prepare(f,glyph,components,count,em,(unsigned)floor(px*64+.5),(unsigned)floor(py*64+.5),grade,shear,true,error);
}
bool font_glyph_bitmap(FontFace *face,uint16_t glyph,double em,FontGlyphBitmap *out,char error[256])
{
    if (!out) return fail(error,"no bitmap output");
    const FontGlyph *g=font_prepare(face,glyph,em,0,0,false,0,error);
    if (!g) return false;
    out->x=g->x; out->y=g->y; out->width=g->width; out->height=g->height;
    out->alpha=g->alpha; out->advance=font_advance(face,glyph,em);
    return true;
}
void font_paint(Raster *target,const FontGlyph *g,int x,int baseline,uint32_t color)
{
    if (!target||!target->pixels||!g||!g->alpha) return;
    const int64_t left=(int64_t)x+g->x,top=(int64_t)baseline+g->y;
    /* Hoist clip intersection out of the per-pixel loop: identical pixels,
     * no per-pixel branch on fully interior glyphs. */
    const int64_t clip_l=target->clip.x,clip_t=target->clip.y;
    const int64_t clip_r=clip_l+target->clip.width,clip_b=clip_t+target->clip.height;
    const int64_t x0=left>clip_l?left:clip_l,x1=left+g->width<clip_r?left+g->width:clip_r;
    const int64_t y0=top>clip_t?top:clip_t,y1=top+g->height<clip_b?top+g->height:clip_b;
    if (x0>=x1||y0>=y1) return;
    /* Narrow only after intersection: extreme offscreen origins must not
     * wrap a clip offset into a negative bitmap index. */
    const int row0=(int)(y0-top),row1=(int)(y1-top),col0=(int)(x0-left),col1=(int)(x1-left);
    /* Glyph coverage is bimodal: interiors are solid 255, only the thin
     * antialiased rim carries fractions. Hoist the full-coverage source —
     * for opaque ink raster_over then degenerates to a store — so interior
     * pixels skip the per-pixel premultiply. Identical pixels: raster_rgba
     * at alpha=255 is the same value every iteration computed. */
    const RasterColor full=raster_rgba(color,255);
    for (int row=row0;row<row1;++row) {
        const int64_t yy=top+row;
        const unsigned char *mask=g->alpha+(size_t)row*g->width;
        /* Start at the clipped column: a negative glyph origin must not
         * construct an out-of-array pointer before indexing back into it. */
        RasterColor *pixels=target->pixels+(size_t)yy*target->width+(size_t)x0;
        for (int col=col0;col<col1;++col) {
            const unsigned alpha=mask[col]; if (!alpha) continue;
            pixels[col-col0]=raster_over(alpha==255?full:raster_rgba(color,alpha),pixels[col-col0]);
        }
    }
}
void font_paint_bold(Raster *target,const FontGlyph *g,int x,int baseline,uint32_t color)
{
    font_paint(target,g,x,baseline,color);
    font_paint(target,g,x+1,baseline,color);
}
void font_outline_free(FontOutline *o)
{
    if (!o) return; free(o->points); free(o->ends); *o=(FontOutline){0};
}
void font_outline_renderer_free(FontOutlineRenderer *r)
{
    if (!r) return; free(r->points); free(r->edges); coverage_free(&r->coverage); *r=(FontOutlineRenderer){0};
}
bool font_outline_valid(const FontOutline *o)
{
    if (!o||!isfinite(o->advance)||o->advance<0||o->count>o->capacity||o->contours>o->end_capacity||
        (o->count&&!o->points)||(o->contours&&!o->ends)||(!o->count!=!o->contours)) return false;
    size_t first=0;
    for (size_t i=0;i<o->contours;++i) { if (o->ends[i]<first||o->ends[i]>=o->count) return false; first=o->ends[i]+1; }
    if (first!=o->count) return false;
    for (size_t i=0;i<o->count;++i) {
        if (!isfinite(o->points[i].x)||!isfinite(o->points[i].y)) return false;
        if (o->points[i].cubic&&o->points[i].on) return false;
    }
    return true;
}
bool font_outline_extract(const FontFace *f,uint16_t glyph,FontOutline *out,char error[256])
{
    if (!out||!f||!f->bytes.data||glyph>=f->glyphs) return fail(error,"invalid editable glyph request");
    FontOutline o={0};
    if (!outline(f,glyph,&o,error)) { font_outline_free(&o); return false; }
    for (size_t i=0;i<o.count;++i) { o.points[i].x/=f->units; o.points[i].y/=f->units; }
    o.advance=font_advance(f,glyph,1); font_outline_free(out); *out=o; return true;
}
static bool append_outline(const FontFace *f,uint16_t glyph,FontOutline *out,double x,double y,double units,char error[256])
{
    /* Constant-time storage checks: rechecking every previous point would
     * make construction of a long mark cluster quadratic. Full grammar is
     * checked once by font_outline_draw before projecting any geometry. */
    if (!f||!f->bytes.data||!out||glyph>=f->glyphs||!isfinite(out->advance)||out->advance<0||
        out->count>out->capacity||out->contours>out->end_capacity||
        (out->count&&!out->points)||(out->contours&&!out->ends)||(!out->count!=!out->contours)||
        (out->contours&&out->ends[out->contours-1]!=out->count-1)||!isfinite(x)||!isfinite(y))
        return fail(error,"invalid appended glyph request");
    const Fnt1Glyph *g=&f->fnt1.glyphs[glyph];
    if (g->npoints>SIZE_MAX-out->count||g->contours>SIZE_MAX-out->contours)
        return fail(error,"appended glyph size overflow");
    for (uint16_t i=0;i<g->npoints;++i)
        if (!isfinite(x+g->points[i].x/units)||!isfinite(y+g->points[i].y/units)) return fail(error,"nonfinite appended point");
    if (!grow((void **)&out->points,&out->capacity,out->count+g->npoints,sizeof(*out->points))||
        !grow((void **)&out->ends,&out->end_capacity,out->contours+g->contours,sizeof(*out->ends)))
        return fail(error,"appended glyph allocation failed");
    const size_t first=out->count;
    for (uint16_t i=0;i<g->npoints;++i) {
        const Fnt1Point p=g->points[i];
        out->points[out->count++]=(FontPoint){x+p.x/units,y+p.y/units,(p.flags&1)!=0,(p.flags&2)!=0};
    }
    for (uint16_t i=0;i<g->contours;++i) out->ends[out->contours++]=first+g->ends[i];
    return true;
}
bool font_outline_append(const FontFace *f,uint16_t glyph,FontOutline *out,double x,double y,char error[256])
{
    return append_outline(f,glyph,out,x,y,f?f->units:1,error);
}
bool font_outline_mix(FontOutline *out,const FontOutline *a,const FontOutline *b,double t,char error[256])
{
    /* Whole-struct aliasing (out == a or out == b) is supported; shared
     * point/end storage between distinct structs is not. Callers keep
     * editable outlines disjoint except for in-place morphs. */
    if (!out||!font_outline_valid(a)||!font_outline_valid(b)||!isfinite(t)||t<0||t>1||a->count!=b->count||a->contours!=b->contours) return fail(error,"Morph requires valid corresponding outlines and amount in [0,1]");
    for (size_t i=0;i<a->contours;++i) if (a->ends[i]!=b->ends[i]) return fail(error,"Morph contour correspondence differs");
    for (size_t i=0;i<a->count;++i) {
        if (a->points[i].on!=b->points[i].on||a->points[i].cubic!=b->points[i].cubic) return fail(error,"Morph control-point roles differ");
        if (!isfinite(a->points[i].x*(1-t)+b->points[i].x*t)||!isfinite(a->points[i].y*(1-t)+b->points[i].y*t)) return fail(error,"Nonfinite morph result");
    }
    if (!grow((void **)&out->points,&out->capacity,a->count,sizeof(FontPoint))||!grow((void **)&out->ends,&out->end_capacity,a->contours,sizeof(size_t))) return fail(error,"Morph storage allocation failed");
    for (size_t i=0;i<a->count;++i) out->points[i]=(FontPoint){a->points[i].x*(1-t)+b->points[i].x*t,a->points[i].y*(1-t)+b->points[i].y*t,a->points[i].on,a->points[i].cubic};
    if (a!=out&&a->contours) memcpy(out->ends,a->ends,a->contours*sizeof(size_t));
    out->count=a->count; out->contours=a->contours; out->advance=a->advance*(1-t)+b->advance*t; return true;
}
bool font_outline_flatten(FontOutline *out,const FontOutline *in,double tolerance,char error[256])
{
    if (!out||!font_outline_valid(in)||!isfinite(tolerance)||tolerance<=0) return fail(error,"Invalid outline flattening request");
    FontOutline result={.advance=in->advance}; Edges edges={0}; bool ok=true; size_t start=0;
    const double scale=1/(64*tolerance);
    if (!isfinite(scale)||scale<=0) return fail(error,"Outline tolerance is not representable");
    for (size_t i=0;i<in->count;++i) if (!isfinite(in->points[i].x*scale)||!isfinite(in->points[i].y*scale)||
        fabs(in->points[i].x*scale)>INT_MAX/4.0||fabs(in->points[i].y*scale)>INT_MAX/4.0) return fail(error,"Outline tolerance/coordinates are not representable");
    for (size_t c=0;c<in->contours&&ok;++c) {
        size_t end=in->ends[c]-start;
        const FontOutline single={.points=in->points+start,.count=end+1,.ends=&end,.contours=1}; edges.count=0;
        ok=flatten(&single,&edges,scale,0,0,0)&&grow((void **)&result.points,&result.capacity,result.count+edges.count,sizeof(FontPoint))&&grow((void **)&result.ends,&result.end_capacity,result.contours+1,sizeof(size_t));
        if (ok&&edges.count) {
            for (size_t i=0;i<edges.count;++i) result.points[result.count++]=(FontPoint){edges.edges[i].x0/scale,-edges.edges[i].y0/scale,true,false};
            result.ends[result.contours++]=result.count-1;
        }
        start=in->ends[c]+1;
    }
    free(edges.edges);
    if (!ok||!font_outline_valid(&result)) { font_outline_free(&result); return fail(error,"Outline flattening allocation/geometry failed"); }
    font_outline_free(out); *out=result; return true;
}
typedef struct { Raster *raster; uint32_t color; } OutlinePaint;
static void outline_row(void *context,int x,int y,const double *alpha,size_t length)
{
    const OutlinePaint *p=context;
    for (size_t i=0;i<length;++i) {
        const size_t at=(size_t)y*p->raster->width+(size_t)x+i;
        p->raster->pixels[at]=raster_over(raster_rgba(p->color,coverage_alpha(alpha[i])),p->raster->pixels[at]);
    }
}
bool font_outline_draw(FontOutlineRenderer *r,Raster *target,const FontOutline *o,FontTransform t,uint32_t color,char error[256])
{
    if (!r||!target||!target->pixels||!font_outline_valid(o)||!isfinite(t.xx)||!isfinite(t.xy)||!isfinite(t.yx)||!isfinite(t.yy)||
        !isfinite(t.x)||!isfinite(t.y)||!isfinite(t.grade)||t.grade<0) return fail(error,"Invalid editable glyph rendering state");
    if (!o->count) return true;
    if (!grow((void **)&r->points,&r->point_capacity,o->count,sizeof(FontPoint))) return fail(error,"Editable glyph projection allocation failed");
    for (size_t i=0;i<o->count;++i) {
        const FontPoint p=o->points[i];
        /* flatten() converts Y-up to device Y-down. */
        r->points[i]=(FontPoint){t.xx*p.x+t.xy*p.y+t.x,-(t.yx*p.x+t.yy*p.y+t.y),p.on,p.cubic};
        if (!isfinite(r->points[i].x)||!isfinite(r->points[i].y)||fabs(r->points[i].x)>INT_MAX/4.0||fabs(r->points[i].y)>INT_MAX/4.0) return fail(error,"Editable glyph projection is not representable");
    }
    const Outline projected={.points=r->points,.count=o->count,.ends=o->ends,.contours=o->contours};
    Edges e={.edges=r->edges,.capacity=r->edge_capacity};
    const bool ok=flatten(&projected,&e,1,0,0,0); r->edges=e.edges; r->edge_capacity=e.capacity; r->edge_count=e.count;
    if (!ok) return fail(error,"Editable glyph contour allocation failed");
    if (!e.count) return true;
    double x0=INFINITY,y0=INFINITY,x1=-INFINITY,y1=-INFINITY;
    for (size_t i=0;i<e.count;++i) { const CoverageEdge edge=e.edges[i]; x0=fmin(x0,fmin(edge.x0,edge.x1)); x1=fmax(x1,fmax(edge.x0,edge.x1)); y0=fmin(y0,fmin(edge.y0,edge.y1)); y1=fmax(y1,fmax(edge.y0,edge.y1)); }
    const RasterClip c=target->clip;
    const int x=(int)fmax(c.x,fmin(c.x+c.width,floor(x0-t.grade))),y=(int)fmax(c.y,fmin(c.y+c.height,floor(y0)));
    const int right=(int)fmax(x,fmin(c.x+c.width,ceil(x1+t.grade))),bottom=(int)fmax(y,fmin(c.y+c.height,ceil(y1)));
    OutlinePaint paint={target,color};
    return coverage_integrate(&r->coverage,e.edges,e.count,x,y,right-x,bottom-y,t.grade,outline_row,&paint)?true:fail(error,"Editable glyph coverage failed");
}
