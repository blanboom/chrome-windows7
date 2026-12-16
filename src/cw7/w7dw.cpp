// w7dw.dll - DirectWrite compatibility proxy for Windows 7.
//
// Chrome's DWriteFontProxyImpl CHECKs that the factory supports
// IDWriteFactory2 and IDWriteFactory3 (Windows 8+/8.1+ interfaces).
// On Win7 the real factory only implements IDWriteFactory1, so the CHECK
// fails with a FATAL in the browser process (STATUS_BREAKPOINT), killing
// the whole browser when the font proxy initializes.
//
// This DLL replaces the dwrite.dll import: DWriteCreateFactory forwards to
// the real one and wraps the returned factory in a COM object that also
// answers QueryInterface for IDWriteFactory2/3. Methods with a Win7
// equivalent are delegated; Win8+-only methods degrade gracefully
// (E_NOTIMPL + null out-params), which all Chromium call sites tolerate.
//
// Build: x86_64-w64-mingw32-g++ -shared -O2 -s w7dw.cpp w7dw.def -ldwrite -o w7dw.dll

#include <windows.h>
#include <new>
#include <initguid.h>
#include <dwrite.h>
#include <dwrite_1.h>
#include <dwrite_2.h>
#include <dwrite_3.h>
#include <atomic>

static HRESULT NotImplOut(void* out) {
    if (out) *(void**)out = nullptr;
    return E_NOTIMPL;
}

class W7Factory : public IDWriteFactory3 {
public:
    explicit W7Factory(IDWriteFactory* inner) : inner_(inner), refs_(1) {
        if (inner_) inner_->AddRef();
    }

    // ---- IUnknown ----
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        if (riid == __uuidof(IUnknown) || riid == __uuidof(IDWriteFactory) ||
            riid == __uuidof(IDWriteFactory1) || riid == __uuidof(IDWriteFactory2) ||
            riid == __uuidof(IDWriteFactory3)) {
            *ppv = static_cast<IDWriteFactory3*>(this);
            AddRef();
            return S_OK;
        }
        return inner_->QueryInterface(riid, ppv);
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return ++refs_; }
    ULONG STDMETHODCALLTYPE Release() override {
        ULONG n = --refs_;
        if (n == 0) { inner_->Release(); delete this; }
        return n;
    }

    // ---- IDWriteFactory (Win7 has all of these: delegate) ----
    HRESULT STDMETHODCALLTYPE GetSystemFontCollection(
        IDWriteFontCollection** collection, WINBOOL check_for_updates) override {
        return inner_->GetSystemFontCollection(collection, check_for_updates);
    }
    HRESULT STDMETHODCALLTYPE CreateCustomFontCollection(
        IDWriteFontCollectionLoader* loader, const void* key, UINT32 key_size,
        IDWriteFontCollection** collection) override {
        return inner_->CreateCustomFontCollection(loader, key, key_size, collection);
    }
    HRESULT STDMETHODCALLTYPE RegisterFontCollectionLoader(
        IDWriteFontCollectionLoader* loader) override {
        return inner_->RegisterFontCollectionLoader(loader);
    }
    HRESULT STDMETHODCALLTYPE UnregisterFontCollectionLoader(
        IDWriteFontCollectionLoader* loader) override {
        return inner_->UnregisterFontCollectionLoader(loader);
    }
    HRESULT STDMETHODCALLTYPE CreateFontFileReference(
        const WCHAR* path, const FILETIME* write_time,
        IDWriteFontFile** file) override {
        return inner_->CreateFontFileReference(path, write_time, file);
    }
    HRESULT STDMETHODCALLTYPE CreateCustomFontFileReference(
        const void* key, UINT32 key_size, IDWriteFontFileLoader* loader,
        IDWriteFontFile** file) override {
        return inner_->CreateCustomFontFileReference(key, key_size, loader, file);
    }
    HRESULT STDMETHODCALLTYPE CreateFontFace(
        DWRITE_FONT_FACE_TYPE face_type, UINT32 file_count,
        IDWriteFontFile* const* files, UINT32 index,
        DWRITE_FONT_SIMULATIONS simulations, IDWriteFontFace** face) override {
        return inner_->CreateFontFace(face_type, file_count, files, index,
                                      simulations, face);
    }
    HRESULT STDMETHODCALLTYPE CreateRenderingParams(
        IDWriteRenderingParams** params) override {
        return inner_->CreateRenderingParams(params);
    }
    HRESULT STDMETHODCALLTYPE CreateMonitorRenderingParams(
        HMONITOR monitor, IDWriteRenderingParams** params) override {
        return inner_->CreateMonitorRenderingParams(monitor, params);
    }
    HRESULT STDMETHODCALLTYPE CreateCustomRenderingParams(
        FLOAT gamma, FLOAT enhanced_contrast, FLOAT cleartype_level,
        DWRITE_PIXEL_GEOMETRY geometry, DWRITE_RENDERING_MODE mode,
        IDWriteRenderingParams** params) override {
        return inner_->CreateCustomRenderingParams(
            gamma, enhanced_contrast, cleartype_level, geometry, mode, params);
    }
    HRESULT STDMETHODCALLTYPE RegisterFontFileLoader(
        IDWriteFontFileLoader* loader) override {
        return inner_->RegisterFontFileLoader(loader);
    }
    HRESULT STDMETHODCALLTYPE UnregisterFontFileLoader(
        IDWriteFontFileLoader* loader) override {
        return inner_->UnregisterFontFileLoader(loader);
    }
    HRESULT STDMETHODCALLTYPE CreateTextFormat(
        const WCHAR* family_name, IDWriteFontCollection* collection,
        DWRITE_FONT_WEIGHT weight, DWRITE_FONT_STYLE style,
        DWRITE_FONT_STRETCH stretch, FLOAT size, const WCHAR* locale,
        IDWriteTextFormat** format) override {
        return inner_->CreateTextFormat(family_name, collection, weight, style,
                                        stretch, size, locale, format);
    }
    HRESULT STDMETHODCALLTYPE CreateTypography(IDWriteTypography** t) override {
        return inner_->CreateTypography(t);
    }
    HRESULT STDMETHODCALLTYPE GetGdiInterop(IDWriteGdiInterop** g) override {
        return inner_->GetGdiInterop(g);
    }
    HRESULT STDMETHODCALLTYPE CreateTextLayout(
        const WCHAR* string, UINT32 length, IDWriteTextFormat* format,
        FLOAT max_w, FLOAT max_h, IDWriteTextLayout** layout) override {
        return inner_->CreateTextLayout(string, length, format, max_w, max_h,
                                        layout);
    }
    HRESULT STDMETHODCALLTYPE CreateGdiCompatibleTextLayout(
        const WCHAR* string, UINT32 length, IDWriteTextFormat* format,
        FLOAT layout_w, FLOAT layout_h, FLOAT pixels_per_dip,
        const DWRITE_MATRIX* transform, WINBOOL use_gdi_natural,
        IDWriteTextLayout** layout) override {
        return inner_->CreateGdiCompatibleTextLayout(
            string, length, format, layout_w, layout_h, pixels_per_dip,
            transform, use_gdi_natural, layout);
    }
    HRESULT STDMETHODCALLTYPE CreateEllipsisTrimmingSign(
        IDWriteTextFormat* format,
        IDWriteInlineObject** trimming_sign) override {
        return inner_->CreateEllipsisTrimmingSign(format, trimming_sign);
    }
    HRESULT STDMETHODCALLTYPE CreateTextAnalyzer(
        IDWriteTextAnalyzer** analyzer) override {
        return inner_->CreateTextAnalyzer(analyzer);
    }
    HRESULT STDMETHODCALLTYPE CreateNumberSubstitution(
        DWRITE_NUMBER_SUBSTITUTION_METHOD method, const WCHAR* locale,
        WINBOOL ignore_user_override,
        IDWriteNumberSubstitution** substitution) override {
        return inner_->CreateNumberSubstitution(method, locale,
                                                ignore_user_override,
                                                substitution);
    }
    HRESULT STDMETHODCALLTYPE CreateGlyphRunAnalysis(
        const DWRITE_GLYPH_RUN* run, FLOAT pixels_per_dip,
        const DWRITE_MATRIX* transform, DWRITE_RENDERING_MODE rendering_mode,
        DWRITE_MEASURING_MODE measuring_mode, FLOAT baseline_x,
        FLOAT baseline_y, IDWriteGlyphRunAnalysis** analysis) override {
        return inner_->CreateGlyphRunAnalysis(run, pixels_per_dip, transform,
                                            rendering_mode, measuring_mode,
                                            baseline_x, baseline_y, analysis);
    }

    // ---- IDWriteFactory1 ----
    HRESULT STDMETHODCALLTYPE GetEudcFontCollection(
        IDWriteFontCollection** collection, WINBOOL check_for_updates) override {
        IDWriteFactory1* f1 = nullptr;
        HRESULT hr = inner_->QueryInterface(__uuidof(IDWriteFactory1), (void**)&f1);
        if (FAILED(hr)) { if (collection) *collection = nullptr; return hr; }
        hr = f1->GetEudcFontCollection(collection, check_for_updates);
        f1->Release();
        return hr;
    }
    HRESULT STDMETHODCALLTYPE CreateCustomRenderingParams(
        FLOAT gamma, FLOAT enh_contrast, FLOAT enh_contrast_grayscale,
        FLOAT cleartype_level, DWRITE_PIXEL_GEOMETRY geometry,
        DWRITE_RENDERING_MODE mode, IDWriteRenderingParams1** params) override {
        (void)enh_contrast_grayscale;
        IDWriteRenderingParams* base = nullptr;
        HRESULT hr = inner_->CreateCustomRenderingParams(
            gamma, enh_contrast, cleartype_level, geometry, mode, &base);
        *params = reinterpret_cast<IDWriteRenderingParams1*>(base);
        return hr;
    }

    // ---- IDWriteFactory2 (Win8+: degrade where no Win7 equivalent) ----
    HRESULT STDMETHODCALLTYPE GetSystemFontFallback(
        IDWriteFontFallback** fallback) override {
        return NotImplOut(fallback);
    }
    HRESULT STDMETHODCALLTYPE CreateFontFallbackBuilder(
        IDWriteFontFallbackBuilder** builder) override {
        return NotImplOut(builder);
    }
    HRESULT STDMETHODCALLTYPE TranslateColorGlyphRun(
        FLOAT origin_x, FLOAT origin_y, const DWRITE_GLYPH_RUN* run,
        const DWRITE_GLYPH_RUN_DESCRIPTION* descr,
        DWRITE_MEASURING_MODE mode, const DWRITE_MATRIX* transform,
        UINT32 palette_index,
        IDWriteColorGlyphRunEnumerator** layers) override {
        (void)origin_x; (void)origin_y; (void)run; (void)descr; (void)mode;
        (void)transform; (void)palette_index;
        return NotImplOut(layers);
    }
    HRESULT STDMETHODCALLTYPE CreateCustomRenderingParams(
        FLOAT gamma, FLOAT contrast, FLOAT grayscale_contrast,
        FLOAT cleartype_level, DWRITE_PIXEL_GEOMETRY geometry,
        DWRITE_RENDERING_MODE mode, DWRITE_GRID_FIT_MODE grid_fit,
        IDWriteRenderingParams2** params) override {
        (void)grayscale_contrast; (void)grid_fit;
        IDWriteRenderingParams* base = nullptr;
        HRESULT hr = inner_->CreateCustomRenderingParams(
            gamma, contrast, cleartype_level, geometry, mode, &base);
        *params = reinterpret_cast<IDWriteRenderingParams2*>(base);
        return hr;
    }
    HRESULT STDMETHODCALLTYPE CreateGlyphRunAnalysis(
        const DWRITE_GLYPH_RUN* run, const DWRITE_MATRIX* transform,
        DWRITE_RENDERING_MODE rendering_mode,
        DWRITE_MEASURING_MODE measuring_mode, DWRITE_GRID_FIT_MODE grid_fit,
        DWRITE_TEXT_ANTIALIAS_MODE antialias, FLOAT origin_x, FLOAT origin_y,
        IDWriteGlyphRunAnalysis** analysis) override {
        (void)grid_fit; (void)antialias;
        return inner_->CreateGlyphRunAnalysis(run, 1.0f, transform,
                                            rendering_mode, measuring_mode,
                                            origin_x, origin_y, analysis);
    }

    // ---- IDWriteFactory3 (Win8.1+: degrade where no Win7 equivalent) ----
    HRESULT STDMETHODCALLTYPE CreateGlyphRunAnalysis(
        const DWRITE_GLYPH_RUN* run, const DWRITE_MATRIX* transform,
        DWRITE_RENDERING_MODE1 rendering_mode,
        DWRITE_MEASURING_MODE measuring_mode, DWRITE_GRID_FIT_MODE grid_fit,
        DWRITE_TEXT_ANTIALIAS_MODE antialias, FLOAT origin_x, FLOAT origin_y,
        IDWriteGlyphRunAnalysis** analysis) override {
        (void)grid_fit; (void)antialias;
        return inner_->CreateGlyphRunAnalysis(
            run, 1.0f, transform, (DWRITE_RENDERING_MODE)rendering_mode,
            measuring_mode, origin_x, origin_y, analysis);
    }
    HRESULT STDMETHODCALLTYPE CreateCustomRenderingParams(
        FLOAT gamma, FLOAT contrast, FLOAT grayscale_contrast,
        FLOAT cleartype_level, DWRITE_PIXEL_GEOMETRY geometry,
        DWRITE_RENDERING_MODE1 mode, DWRITE_GRID_FIT_MODE grid_fit,
        IDWriteRenderingParams3** params) override {
        (void)grayscale_contrast; (void)grid_fit;
        IDWriteRenderingParams* base = nullptr;
        HRESULT hr = inner_->CreateCustomRenderingParams(
            gamma, contrast, cleartype_level, geometry,
            (DWRITE_RENDERING_MODE)mode, &base);
        *params = reinterpret_cast<IDWriteRenderingParams3*>(base);
        return hr;
    }
    HRESULT STDMETHODCALLTYPE CreateFontFaceReference_(
        IDWriteFontFile* file, UINT32 index,
        DWRITE_FONT_SIMULATIONS simulations,
        IDWriteFontFaceReference** reference) override {
        (void)file; (void)index; (void)simulations;
        return NotImplOut(reference);
    }
    HRESULT STDMETHODCALLTYPE CreateFontFaceReference(
        const WCHAR* path, const FILETIME* write_time, UINT32 index,
        DWRITE_FONT_SIMULATIONS simulations,
        IDWriteFontFaceReference** reference) override {
        (void)path; (void)write_time; (void)index; (void)simulations;
        return NotImplOut(reference);
    }
    HRESULT STDMETHODCALLTYPE GetSystemFontSet(IDWriteFontSet** set) override {
        return NotImplOut(set);
    }
    HRESULT STDMETHODCALLTYPE CreateFontSetBuilder(
        IDWriteFontSetBuilder** builder) override {
        return NotImplOut(builder);
    }
    HRESULT STDMETHODCALLTYPE CreateFontCollectionFromFontSet(
        IDWriteFontSet* set, IDWriteFontCollection1** collection) override {
        (void)set;
        return NotImplOut(collection);
    }
    HRESULT STDMETHODCALLTYPE GetSystemFontCollection(
        WINBOOL include_downloadable, IDWriteFontCollection1** collection,
        WINBOOL check_for_updates) override {
        (void)include_downloadable;
        IDWriteFontCollection* base = nullptr;
        HRESULT hr = inner_->GetSystemFontCollection(&base, check_for_updates);
        *collection = reinterpret_cast<IDWriteFontCollection1*>(base);
        return hr;
    }
    HRESULT STDMETHODCALLTYPE GetFontDownloadQueue(
        IDWriteFontDownloadQueue** queue) override {
        return NotImplOut(queue);
    }

private:
    IDWriteFactory* inner_;
    std::atomic<ULONG> refs_;
};

// Calls the real dwrite.dll import directly (linked via -ldwrite); the
// loader resolves it at module load, so this is safe under the loader lock.
extern "C" HRESULT WINAPI W7DWriteCreateFactory(
    DWRITE_FACTORY_TYPE type, REFIID iid, IUnknown** factory) {
    if (!factory) return E_POINTER;

    // Only wrap the factory interfaces we can substitute for.
    if (iid == __uuidof(IUnknown) || iid == __uuidof(IDWriteFactory) ||
        iid == __uuidof(IDWriteFactory1) || iid == __uuidof(IDWriteFactory2) ||
        iid == __uuidof(IDWriteFactory3)) {
        IDWriteFactory* inner = nullptr;
        HRESULT hr = DWriteCreateFactory(type, __uuidof(IDWriteFactory),
                                         (IUnknown**)&inner);
        if (FAILED(hr)) return hr;
        *factory = new (std::nothrow) W7Factory(inner);
        if (!*factory) { inner->Release(); return E_OUTOFMEMORY; }
        return S_OK;
    }
    return DWriteCreateFactory(type, iid, factory);
}
