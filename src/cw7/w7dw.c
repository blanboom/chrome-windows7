/* w7dw.dll - DirectWrite compatibility proxy for Windows 7.
 *
 * Chrome's DWriteFontProxyImpl CHECKs that the DWrite factory supports
 * IDWriteFactory2/3 (Windows 8+/8.1+). Win7 only has IDWriteFactory1, so
 * the CHECK fires a FATAL (STATUS_BREAKPOINT) in the browser process.
 *
 * Instead of wrapping the factory in a foreign COM object, this DLL swaps
 * the real factory object's vtable for an extended copy: entries 0-23 are
 * the real Win7 implementation pointers operating on the real object,
 * slots 24-39 implement/degrade the IDWriteFactory1/2/3 extras. Only
 * QueryInterface/AddRef/Release are intercepted so QI for factory2/3
 * succeeds and object lifetime keeps a reference on the real object.
 */

#include <windows.h>
#include <string.h>
#include <stdlib.h>

typedef HRESULT (WINAPI *QIFn)(IUnknown*, REFIID, void**);
typedef ULONG (WINAPI *ULFn)(IUnknown*);

static const GUID IID_IDWriteFactory  = {0xb859ee5a,0xd838,0x4b5b,{0xa2,0xe8,0x1a,0xdc,0x7d,0x93,0xdb,0x48}};
static const GUID IID_IDWriteFactory1 = {0x30572f99,0xdac6,0x41db,{0xa1,0x6e,0x04,0x86,0x30,0x7e,0x60,0x6a}};
static const GUID IID_IDWriteFactory2 = {0x0439fc60,0xca44,0x4994,{0x8d,0xee,0x3a,0x9a,0xf7,0xb7,0x32,0xec}};
static const GUID IID_IDWriteFactory3 = {0x9a1b41c3,0xd3bb,0x466a,{0x87,0xfc,0xfe,0x67,0x55,0x6a,0x3b,0x65}};
static const GUID IID_IUnknown_       = {0x00000000,0x0000,0x0000,{0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46}};

static int SameGuid(REFGUID a, const GUID* b) {
    return a && b && memcmp(a, b, sizeof(GUID)) == 0;
}

/* per-object state kept in a small side table keyed by object pointer */
#define MAXOBJS 64
typedef struct { IUnknown* obj; void** orig; void** copy; } ObjEnt;
static ObjEnt g_objs[MAXOBJS];
static LONG g_objs_lock = 0;

static ObjEnt* FindObj(IUnknown* obj) {
    int i;
    for (i = 0; i < MAXOBJS; i++)
        if (g_objs[i].obj == obj) return &g_objs[i];
    return NULL;
}

static HRESULT NotImplOut(void* out) {
    if (out) *(void**)out = NULL;
    return E_NOTIMPL;
}

/* ---------- intercepted IUnknown ---------- */
static HRESULT WINAPI XQI(IUnknown* self, REFIID riid, void** ppv) {
    ObjEnt* e = FindObj(self);
    QIFn orig;
    if (!e) return E_NOINTERFACE;
    if (!ppv) return E_POINTER;
    orig = (QIFn)e->orig[0];
    if (SameGuid(riid, &IID_IUnknown_) || SameGuid(riid, &IID_IDWriteFactory) ||
        SameGuid(riid, &IID_IDWriteFactory1) || SameGuid(riid, &IID_IDWriteFactory2) ||
        SameGuid(riid, &IID_IDWriteFactory3)) {
        HRESULT hr = orig(self, &IID_IDWriteFactory, ppv);
        if (SUCCEEDED(hr)) return S_OK;
        /* fall through to normal path if base QI fails */
    }
    return orig(self, riid, ppv);
}
static ULONG WINAPI XAddRef(IUnknown* self) {
    ObjEnt* e = FindObj(self);
    if (!e) return 1;
    return ((ULFn)e->orig[1])(self);
}
static ULONG WINAPI XRelease(IUnknown* self) {
    ObjEnt* e = FindObj(self);
    ULONG n;
    if (!e) return 0;
    n = ((ULFn)e->orig[2])(self);
    if (n == 0) {
        /* object gone; drop table entry (vtable copy memory leaked, tiny) */
        while (InterlockedCompareExchange(&g_objs_lock, 1, 0)) Sleep(0);
        e->obj = NULL; e->orig = NULL; e->copy = NULL;
        InterlockedExchange(&g_objs_lock, 0);
    }
    return n;
}

/* ---------- vtable slot helpers ---------- */
#define VT(obj) ((void***)obj)[0]

/* factory1 extras */
static HRESULT WINAPI M_GetEudc(IUnknown* self, void** coll, int upd) {
    typedef HRESULT (WINAPI *Fn)(IUnknown*, void**, int);
    /* real Win7 factory implements GetEudcFontCollection via IDWriteFactory1;
     * the base vtable slot 21 is beyond the v1 table, so query factory1. */
    ObjEnt* e = FindObj(self);
    IUnknown* f1 = NULL;
    Fn fn;
    HRESULT hr;
    if (!e) return E_FAIL;
    hr = ((QIFn)e->orig[0])(self, &IID_IDWriteFactory1, (void**)&f1);
    if (FAILED(hr) || !f1) return NotImplOut(coll);
    fn = (Fn)VT(f1)[24];
    hr = fn(f1, coll, upd);
    ((ULFn)VT(f1)[2])(f1);
    return hr;
}
static HRESULT WINAPI M_CCRP1(IUnknown* self, FLOAT g, FLOAT ec, FLOAT ecg,
                              FLOAT cl, int geom, int mode, void** out) {
    typedef HRESULT (WINAPI *Fn)(IUnknown*, FLOAT, FLOAT, FLOAT, int, int, void**);
    Fn fn = (Fn)VT(self)[12];  /* base CreateCustomRenderingParams, idx 3+9 */
    (void)ecg;
    return fn(self, g, ec, cl, geom, mode, out);
}


/* ---------- minimal IDWriteFontFallback ----------
 * Win7 has no system font fallback object. Chromium call sites tolerate a
 * null mapped font (it just means no better fallback was found), so
 * MapCharacters reports the whole text as mapped with no font. */
typedef struct { void** lpVtbl; LONG refs; } W7FB;
static HRESULT WINAPI FB_QI(W7FB* self, REFIID riid, void** ppv) {
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    /* IUnknown or IDWriteFontFallback: accept anything, single-interface obj */
    *ppv = self;
    InterlockedIncrement(&self->refs);
    return S_OK;
}
static ULONG WINAPI FB_AddRef(W7FB* self) { return InterlockedIncrement(&self->refs); }
static ULONG WINAPI FB_Release(W7FB* self) {
    LONG n = InterlockedDecrement(&self->refs);
    if (n == 0) free(self);
    return n;
}
static HRESULT WINAPI FB_MapCharacters(W7FB* self, void* src, unsigned pos,
    unsigned len, void* coll, const wchar_t* family, int weight, int style,
    int stretch, unsigned* mappedLen, void** mappedFont, float* scale) {
    if (mappedLen) *mappedLen = len;
    if (mappedFont) *mappedFont = NULL;
    if (scale) *scale = 1.0f;
    return S_OK;
}
static void* FBVtable[] = { (void*)FB_QI, (void*)FB_AddRef, (void*)FB_Release, (void*)FB_MapCharacters };
static HRESULT MakeFontFallback(void** out) {
    W7FB* fb;
    if (!out) return E_POINTER;
    fb = (W7FB*)malloc(sizeof(W7FB));
    if (!fb) return E_OUTOFMEMORY;
    fb->lpVtbl = FBVtable;
    fb->refs = 1;
    *out = fb;
    return S_OK;
}

/* factory2/3 extras */
static HRESULT WINAPI M_GetSystemFontFallback(IUnknown* s, void** o) { return MakeFontFallback(o); }
static HRESULT WINAPI M_CreateFontFallbackBuilder(IUnknown* s, void** o) { return NotImplOut(o); }
static HRESULT WINAPI M_TranslateColorGlyphRun(IUnknown* s, FLOAT x, FLOAT y,
    void* a, void* b, int c, void* d, unsigned e2, void** o) { return NotImplOut(o); }
static HRESULT WINAPI M_CCRP2(IUnknown* self, FLOAT g, FLOAT c, FLOAT gc,
                              FLOAT cl, int geom, int mode, int grid, void** out) {
    typedef HRESULT (WINAPI *Fn)(IUnknown*, FLOAT, FLOAT, FLOAT, int, int, void**);
    Fn fn = (Fn)VT(self)[12];
    (void)gc; (void)grid;
    return fn(self, g, c, cl, geom, mode, out);
}
static HRESULT WINAPI M_CGRA2(IUnknown* self, void* run, void* xform,
    int rmode, int mmode, int grid, int alias, FLOAT x, FLOAT y, void** out) {
    typedef HRESULT (WINAPI *Fn)(IUnknown*, void*, FLOAT, void*, int, int, FLOAT, FLOAT, void**);
    Fn fn = (Fn)VT(self)[23];  /* base CreateGlyphRunAnalysis, idx 3+20 */
    (void)grid; (void)alias;
    return fn(self, run, 1.0f, xform, rmode, mmode, x, y, out);
}
static HRESULT WINAPI M_CFFR_(IUnknown* s, void* a, unsigned b, int c, void** o) { return NotImplOut(o); }
static HRESULT WINAPI M_CFFR(IUnknown* s, void* a, void* b, unsigned c, int d, void** o) { return NotImplOut(o); }
static HRESULT WINAPI M_GSFS(IUnknown* s, void** o) { return NotImplOut(o); }
static HRESULT WINAPI M_CFSB(IUnknown* s, void** o) { return NotImplOut(o); }
static HRESULT WINAPI M_CFCFS(IUnknown* s, void* a, void** o) { return NotImplOut(o); }
static HRESULT WINAPI M_GSFC3(IUnknown* self, int incl, void** coll, int upd) {
    typedef HRESULT (WINAPI *Fn)(IUnknown*, void**, int);
    Fn fn = (Fn)VT(self)[3];  /* base GetSystemFontCollection, idx 3+0 */
    (void)incl;
    return fn(self, coll, upd);
}
static HRESULT WINAPI M_GFDQ(IUnknown* s, void** o) { return NotImplOut(o); }

/* build extended vtable for a real factory object */
static void ExtendFactory(IUnknown* obj) {
    void** orig;
    void** copy;
    int i, slot = -1;
    ObjEnt* e;

    while (InterlockedCompareExchange(&g_objs_lock, 1, 0)) Sleep(0);
    if (FindObj(obj)) { InterlockedExchange(&g_objs_lock, 0); return; }
    for (i = 0; i < MAXOBJS; i++) if (!g_objs[i].obj) { slot = i; break; }
    if (slot < 0) { InterlockedExchange(&g_objs_lock, 0); return; }

    orig = VT(obj);
    copy = (void**)malloc(40 * sizeof(void*));
    if (!copy) { InterlockedExchange(&g_objs_lock, 0); return; }
    for (i = 0; i < 24; i++) copy[i] = orig[i];
    copy[0] = (void*)XQI;
    copy[1] = (void*)XAddRef;
    copy[2] = (void*)XRelease;
    copy[24] = (void*)M_GetEudc;
    copy[25] = (void*)M_CCRP1;
    copy[26] = (void*)M_GetSystemFontFallback;
    copy[27] = (void*)M_CreateFontFallbackBuilder;
    copy[28] = (void*)M_TranslateColorGlyphRun;
    copy[29] = (void*)M_CCRP2;
    copy[30] = (void*)M_CGRA2;
    copy[31] = (void*)M_CGRA2;   /* f3 CreateGlyphRunAnalysis, same degrade */
    copy[32] = (void*)M_CCRP2;  /* f3 CreateCustomRenderingParams */
    copy[33] = (void*)M_CFFR_;
    copy[34] = (void*)M_CFFR;
    copy[35] = (void*)M_GSFS;
    copy[36] = (void*)M_CFSB;
    copy[37] = (void*)M_CFCFS;
    copy[38] = (void*)M_GSFC3;
    copy[39] = (void*)M_GFDQ;

    e = &g_objs[slot];
    e->obj = obj;
    e->orig = orig;
    e->copy = copy;
    /* swap the object's vtable pointer */
    *(void***)obj = copy;
    InterlockedExchange(&g_objs_lock, 0);
}

extern HRESULT WINAPI DWriteCreateFactory(int type, REFIID iid, IUnknown** factory);

HRESULT WINAPI W7DWriteCreateFactory(int type, REFIID iid, IUnknown** factory) {
    HRESULT hr;
    if (!factory) return E_POINTER;
    hr = DWriteCreateFactory(type, iid, factory);
    if (FAILED(hr) || !*factory) return hr;
    if (SameGuid(iid, &IID_IUnknown_) || SameGuid(iid, &IID_IDWriteFactory) ||
        SameGuid(iid, &IID_IDWriteFactory1) || SameGuid(iid, &IID_IDWriteFactory2) ||
        SameGuid(iid, &IID_IDWriteFactory3)) {
        ExtendFactory(*factory);
    }
    return hr;
}
