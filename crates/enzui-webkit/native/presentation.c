#define _GNU_SOURCE
#include <EGL/egl.h>
#include <EGL/eglext.h>
#include <fcntl.h>
#include <gbm.h>
#include <libdrm/drm_fourcc.h>
#include <unistd.h>
#include <wpe/wpe-platform.h>

typedef gboolean (*EnzuiRenderBuffer)(WPEView *, WPEBuffer *, const WPERectangle *, guint, GError **);

typedef struct {
    WPEBufferFormats *(*original)(WPEToplevel *);
} EnzuiFormatsClass;

static gboolean probe_swap_chain_buffer(EGLDisplay egl, struct gbm_device *gbm,
    uint32_t format, gboolean explicit_modifiers)
{
    /* Match the WPE GPU process's render-node swap chain allocation. */
    struct gbm_bo *buffer = gbm_bo_create(gbm, 64, 64, format, GBM_BO_USE_RENDERING);
    if (!buffer)
        return FALSE;

    static const EGLint plane_attributes[][5] = {
        { EGL_DMA_BUF_PLANE0_FD_EXT, EGL_DMA_BUF_PLANE0_OFFSET_EXT, EGL_DMA_BUF_PLANE0_PITCH_EXT,
            EGL_DMA_BUF_PLANE0_MODIFIER_LO_EXT, EGL_DMA_BUF_PLANE0_MODIFIER_HI_EXT },
        { EGL_DMA_BUF_PLANE1_FD_EXT, EGL_DMA_BUF_PLANE1_OFFSET_EXT, EGL_DMA_BUF_PLANE1_PITCH_EXT,
            EGL_DMA_BUF_PLANE1_MODIFIER_LO_EXT, EGL_DMA_BUF_PLANE1_MODIFIER_HI_EXT },
        { EGL_DMA_BUF_PLANE2_FD_EXT, EGL_DMA_BUF_PLANE2_OFFSET_EXT, EGL_DMA_BUF_PLANE2_PITCH_EXT,
            EGL_DMA_BUF_PLANE2_MODIFIER_LO_EXT, EGL_DMA_BUF_PLANE2_MODIFIER_HI_EXT },
        { EGL_DMA_BUF_PLANE3_FD_EXT, EGL_DMA_BUF_PLANE3_OFFSET_EXT, EGL_DMA_BUF_PLANE3_PITCH_EXT,
            EGL_DMA_BUF_PLANE3_MODIFIER_LO_EXT, EGL_DMA_BUF_PLANE3_MODIFIER_HI_EXT },
    };
    const uint64_t modifier = gbm_bo_get_modifier(buffer);
    const gboolean include_modifier = explicit_modifiers && modifier != DRM_FORMAT_MOD_INVALID;
    int planes = gbm_bo_get_plane_count(buffer);
    int fds[G_N_ELEMENTS(plane_attributes)];
    EGLint attributes[7 + G_N_ELEMENTS(plane_attributes) * 10];
    EGLint *next = attributes;
    *next++ = EGL_WIDTH;
    *next++ = (EGLint)gbm_bo_get_width(buffer);
    *next++ = EGL_HEIGHT;
    *next++ = (EGLint)gbm_bo_get_height(buffer);
    *next++ = EGL_LINUX_DRM_FOURCC_EXT;
    *next++ = (EGLint)format;

    gboolean imported = FALSE;
    int exported = 0;
    if (planes > 0 && (guint)planes <= G_N_ELEMENTS(plane_attributes)) {
        for (; exported < planes; ++exported) {
            int fd = gbm_bo_get_fd_for_plane(buffer, exported);
            if (fd < 0)
                break;
            fds[exported] = fd;
            const EGLint *plane = plane_attributes[exported];
            *next++ = plane[0];
            *next++ = fd;
            *next++ = plane[1];
            *next++ = (EGLint)gbm_bo_get_offset(buffer, exported);
            *next++ = plane[2];
            *next++ = (EGLint)gbm_bo_get_stride_for_plane(buffer, exported);
            if (include_modifier) {
                *next++ = plane[3];
                *next++ = (EGLint)(modifier & UINT32_MAX);
                *next++ = plane[4];
                *next++ = (EGLint)(modifier >> 32);
            }
        }
        *next = EGL_NONE;
        PFNEGLCREATEIMAGEKHRPROC create_image =
            (PFNEGLCREATEIMAGEKHRPROC)eglGetProcAddress("eglCreateImageKHR");
        PFNEGLDESTROYIMAGEKHRPROC destroy_image =
            (PFNEGLDESTROYIMAGEKHRPROC)eglGetProcAddress("eglDestroyImageKHR");
        if (exported == planes && create_image && destroy_image) {
            EGLImageKHR image = create_image(egl, EGL_NO_CONTEXT, EGL_LINUX_DMA_BUF_EXT, NULL, attributes);
            imported = image != EGL_NO_IMAGE_KHR;
            if (imported)
                destroy_image(egl, image);
        }
    }
    for (int plane = 0; plane < exported; ++plane)
        close(fds[plane]);
    gbm_bo_destroy(buffer);
    return imported;
}

const char *enzui_wpe_gpu_render_node(void)
{
    WPEDisplay *primary = wpe_display_get_primary();
    WPEDRMDevice *drm = primary ? wpe_display_get_drm_device(primary) : NULL;
    return drm ? wpe_drm_device_get_render_node(drm) : NULL;
}

gboolean enzui_wpe_gpu_compositing_available(void)
{
    const char *node = enzui_wpe_gpu_render_node();
    if (!node)
        return FALSE;

    int fd = open(node, O_RDWR | O_CLOEXEC);
    if (fd < 0)
        return FALSE;

    gboolean available = FALSE;
    struct gbm_device *gbm = gbm_create_device(fd);
    if (gbm) {
        EGLDisplay egl = eglGetPlatformDisplay(EGL_PLATFORM_GBM_KHR, gbm, NULL);
        if (egl != EGL_NO_DISPLAY && eglInitialize(egl, NULL, NULL)) {
            const char *extensions = eglQueryString(egl, EGL_EXTENSIONS);
            if (extensions) {
                g_auto(GStrv) names = g_strsplit(extensions, " ", -1);
                if (g_strv_contains((const char * const *) names, "EGL_EXT_image_dma_buf_import")) {
                    gboolean modifiers = g_strv_contains((const char * const *) names,
                        "EGL_EXT_image_dma_buf_import_modifiers");
                    available = probe_swap_chain_buffer(egl, gbm, GBM_FORMAT_XRGB8888, modifiers)
                        || probe_swap_chain_buffer(egl, gbm, GBM_FORMAT_ARGB8888, modifiers);
                }
            }
            eglTerminate(egl);
        }
        gbm_device_destroy(gbm);
    }
    close(fd);
    return available;
}

static WPEBufferFormats *preferred_formats(WPEToplevel *toplevel)
{
    WPEBufferFormats *formats = g_object_get_data(G_OBJECT(toplevel), "enzui-buffer-formats");
    if (formats)
        return formats;
    EnzuiFormatsClass *klass = g_type_get_qdata(G_OBJECT_TYPE(toplevel),
        g_quark_from_static_string("enzui-formats-class"));
    return klass && klass->original ? klass->original(toplevel) : NULL;
}

gboolean enzui_wpe_set_buffer_formats(WPEView *view, const guint32 *formats,
    const guint64 *modifiers, guint count)
{
    WPEToplevel *toplevel = wpe_view_get_toplevel(view);
    if (!toplevel)
        return FALSE;
    GQuark key = g_quark_from_static_string("enzui-formats-class");
    if (!g_type_get_qdata(G_OBJECT_TYPE(toplevel), key)) {
        EnzuiFormatsClass *saved = g_new(EnzuiFormatsClass, 1);
        WPEToplevelClass *klass = WPE_TOPLEVEL_GET_CLASS(toplevel);
        saved->original = klass->get_preferred_buffer_formats;
        g_type_set_qdata(G_OBJECT_TYPE(toplevel), key, saved);
        klass->get_preferred_buffer_formats = preferred_formats;
    }
    WPEBufferFormats *preferred = NULL;
    if (count) {
        WPEDisplay *display = wpe_view_get_display(view);
        WPEBufferFormatsBuilder *builder = wpe_buffer_formats_builder_new(
            wpe_display_get_drm_device(display));
        wpe_buffer_formats_builder_append_group(builder, NULL, WPE_BUFFER_FORMAT_USAGE_RENDERING);
        for (guint i = 0; i < count; ++i)
            wpe_buffer_formats_builder_append_format(builder, formats[i], modifiers[i]);
        preferred = wpe_buffer_formats_builder_end(builder);
    }
    g_object_set_data_full(G_OBJECT(toplevel), "enzui-buffer-formats", preferred,
        preferred ? g_object_unref : NULL);
    wpe_toplevel_preferred_buffer_formats_changed(toplevel);
    return TRUE;
}

EnzuiRenderBuffer enzui_wpe_swap_render_buffer(WPEView *view, EnzuiRenderBuffer replacement)
{
    WPEViewClass *klass = WPE_VIEW_GET_CLASS(view);
    EnzuiRenderBuffer original = klass->render_buffer;
    klass->render_buffer = replacement;
    return original;
}

static void frame_rendered(WPEView *view, WPEBuffer *buffer, gpointer data)
{
    (void)view;
    (void)buffer;
    guint64 *count = data;
    if (*count != G_MAXUINT64)
        ++*count;
}

void enzui_wpe_observe_frames(WPEView *view)
{
    if (g_object_get_data(G_OBJECT(view), "enzui-rendered-frame-count"))
        return;
    guint64 *count = g_new0(guint64, 1);
    g_object_set_data_full(G_OBJECT(view), "enzui-rendered-frame-count", count, g_free);
    g_signal_connect(view, "buffer-rendered", G_CALLBACK(frame_rendered), count);
}

guint64 enzui_wpe_rendered_frame_count(WPEView *view)
{
    guint64 *count = g_object_get_data(G_OBJECT(view), "enzui-rendered-frame-count");
    return count ? *count : 0;
}

gboolean enzui_wpe_is_process_main_thread(void)
{
    return getpid() == gettid();
}

guint64 enzui_wpe_buffer_identity(WPEBuffer *buffer)
{
    static guint64 next_id = 1;
    guint64 *id = g_object_get_data(G_OBJECT(buffer), "enzui-buffer-identity");
    if (id)
        return *id;
    if (next_id == G_MAXUINT64)
        return 0;
    id = g_new(guint64, 1);
    *id = next_id++;
    g_object_set_data_full(G_OBJECT(buffer), "enzui-buffer-identity", id, g_free);
    return *id;
}

gpointer enzui_wpe_buffer_export_metadata(WPEBuffer *buffer)
{
    return g_object_get_data(G_OBJECT(buffer), "enzui-export-metadata-v1");
}

void enzui_wpe_buffer_set_export_metadata(WPEBuffer *buffer, gpointer data, GDestroyNotify destroy)
{
    g_object_set_data_full(G_OBJECT(buffer), "enzui-export-metadata-v1", data, destroy);
}
