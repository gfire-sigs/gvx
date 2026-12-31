/*
 * Copyright 2026 The gVisor Authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

/*
 * Linux EGL/GBM implementation of the platform GL backend.
 *
 * The historical gl_cgl_* symbol prefix is the shared renderer GL backend
 * interface declared in renderer.h. The macOS implementation is
 * gl_cgl_darwin.c (CGL); this file implements the same callbacks over EGL on a
 * GBM/DRM render node. virglrenderer is built without its own EGL/GLX winsys
 * (platforms= and get_egl_display stays NULL), so it routes context creation,
 * destruction, and make-current to these callbacks, matching the CGL model.
 *
 * The render node, GBM device, and EGL display are all opened before
 * confine_apply installs the seccomp filter. Initialization may open only the
 * selected render node: gl_cgl_init rejects any other DRM or accel character
 * device retained by EGL/GBM, and confine_apply checks again before installing
 * the filter. After confinement the worker only issues DRM ioctls on the
 * retained node descriptors and uses the already loaded userspace driver; the
 * filter allows exactly that.
 */

#include "renderer.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <unistd.h>

#include <gbm.h>
#include <epoxy/egl.h>
#include <epoxy/gl.h>

/*
 * GVX_GPU_RENDER_NODE selects the host DRM render node. The Go client passes
 * the operator value or this same default in the child environment. The
 * renderer requires a real render node (DRM major 226, minor 128 and up) and
 * does not substitute a card node or generic device. The probe context rejects
 * empty GL strings and known Mesa software renderer names; it does not verify
 * hardware acceleration for other EGL implementations.
 */
#define GVX_GPU_RENDER_NODE_ENV "GVX_GPU_RENDER_NODE"
#define GVX_GPU_RENDER_NODE_DEFAULT "/dev/dri/renderD128"

#define EGL_INIT_CONFIG_ATTRIBS 8
#define EGL_CONTEXT_ATTRIBS 16

static int g_drm_fd = -1;
static struct gbm_device *g_gbm = NULL;
static EGLDisplay g_egl_dpy = EGL_NO_DISPLAY;
static EGLConfig g_egl_config = NULL;
static EGLContext g_root_ctx = EGL_NO_CONTEXT;
static uint32_t g_live_contexts = 0;
static bool g_cap_logged = false;
static bool g_inited = false;
static char g_renderer_name[128] = "";

static bool is_render_node(int fd, const char *path, char *err, size_t err_len)
{
	struct stat st;
	if (fstat(fd, &st) != 0) {
		snprintf(err, err_len, "stat render node %s: %s", path, strerror(errno));
		return false;
	}
	if (!S_ISCHR(st.st_mode)) {
		snprintf(err, err_len, "%s is not a character device", path);
		return false;
	}
	if (!confine_rdev_is_render_node(st.st_rdev)) {
		snprintf(err, err_len, "%s is not a DRM render node (device %u:%u)",
		         path, major(st.st_rdev), minor(st.st_rdev));
		return false;
	}
	return true;
}

static int open_render_node(char *err, size_t err_len)
{
	const char *path = getenv(GVX_GPU_RENDER_NODE_ENV);
	if (path == NULL || path[0] == '\0') {
		path = GVX_GPU_RENDER_NODE_DEFAULT;
	}

	/* Pin and validate the inode before invoking a device driver's open. */
	int pinned = open(path, O_PATH | O_CLOEXEC);
	if (pinned < 0) {
		snprintf(err, err_len, "locate render node %s: %s", path, strerror(errno));
		return -1;
	}
	if (!is_render_node(pinned, path, err, err_len)) {
		(void)close(pinned);
		return -1;
	}

	char proc_path[64];
	snprintf(proc_path, sizeof(proc_path), "/proc/self/fd/%d", pinned);
	int fd = open(proc_path, O_RDWR | O_CLOEXEC | O_NOCTTY);
	if (fd < 0) {
		snprintf(err, err_len, "open render node %s: %s", path, strerror(errno));
	}
	(void)close(pinned);
	return fd;
}

/*
 * Creates the GBM device, EGL platform display, and a probe GL context, then
 * rejects empty or known Mesa software renderer strings. Mirrors gl_cgl_init.
 * Leaves no context current and keeps the display/config for later context
 * creation.
 */
int gl_cgl_init(char *err, size_t err_len)
{
	if (g_inited) {
		return 0;
	}
	/* Shader compilation must not depend on cache files after confinement. */
	if (setenv("MESA_SHADER_CACHE_DISABLE", "true", 1) != 0) {
		snprintf(err, err_len, "disable Mesa shader cache: %s", strerror(errno));
		return -1;
	}

	g_drm_fd = open_render_node(err, err_len);
	if (g_drm_fd < 0) {
		return -1;
	}

	g_gbm = gbm_create_device(g_drm_fd);
	if (g_gbm == NULL) {
		snprintf(err, err_len, "gbm_create_device failed for the render node");
		(void)close(g_drm_fd);
		g_drm_fd = -1;
		return -1;
	}

	const char *client_exts = eglQueryString(EGL_NO_DISPLAY, EGL_EXTENSIONS);
	const bool have_platform_base =
	    client_exts != NULL && strstr(client_exts, "EGL_EXT_platform_base") != NULL;
	const bool have_gbm_platform =
	    client_exts != NULL &&
	    (strstr(client_exts, "EGL_KHR_platform_gbm") != NULL ||
	     strstr(client_exts, "EGL_MESA_platform_gbm") != NULL);
	if (!have_platform_base || !have_gbm_platform) {
		snprintf(err, err_len,
		         "EGL_EXT_platform_base and EGL_KHR_platform_gbm are required (client extensions: %s)",
		         client_exts != NULL ? client_exts : "none");
		return -1;
	}

	g_egl_dpy = eglGetPlatformDisplayEXT(EGL_PLATFORM_GBM_KHR, g_gbm, NULL);
	if (g_egl_dpy == EGL_NO_DISPLAY) {
		snprintf(err, err_len, "eglGetPlatformDisplayEXT(GBM) returned no display");
		return -1;
	}

	EGLint egl_major = 0;
	EGLint egl_minor = 0;
	if (!eglInitialize(g_egl_dpy, &egl_major, &egl_minor)) {
		snprintf(err, err_len, "eglInitialize failed: EGL error 0x%x", eglGetError());
		g_egl_dpy = EGL_NO_DISPLAY;
		return -1;
	}

	if (!eglBindAPI(EGL_OPENGL_API)) {
		snprintf(err, err_len, "eglBindAPI(EGL_OPENGL_API) failed: EGL error 0x%x", eglGetError());
		return -1;
	}

	EGLint cfg_attribs[EGL_INIT_CONFIG_ATTRIBS] = {
		EGL_SURFACE_TYPE, EGL_WINDOW_BIT,
		EGL_RENDERABLE_TYPE, EGL_OPENGL_BIT,
		EGL_NONE,
	};
	EGLConfig configs[1];
	EGLint num_configs = 0;
	if (!eglChooseConfig(g_egl_dpy, cfg_attribs, configs, 1, &num_configs) ||
	    num_configs <= 0) {
		snprintf(err, err_len, "no desktop OpenGL EGL config is available on the render node");
		return -1;
	}
	g_egl_config = configs[0];

	EGLContext probe = eglCreateContext(g_egl_dpy, g_egl_config, EGL_NO_CONTEXT, NULL);
	if (probe == EGL_NO_CONTEXT) {
		snprintf(err, err_len, "eglCreateContext probe failed: EGL error 0x%x", eglGetError());
		return -1;
	}

	if (!eglMakeCurrent(g_egl_dpy, EGL_NO_SURFACE, EGL_NO_SURFACE, probe)) {
		snprintf(err, err_len,
		         "eglMakeCurrent surfaceless probe failed: EGL error 0x%x (EGL_KHR_surfaceless_context is required)",
		         eglGetError());
		(void)eglDestroyContext(g_egl_dpy, probe);
		return -1;
	}

	const char *raw_renderer = (const char *)glGetString(GL_RENDERER);
	const char *raw_version = (const char *)glGetString(GL_VERSION);

	char renderer_buf[128];
	char version_buf[128];
	renderer_buf[0] = '\0';
	version_buf[0] = '\0';
	if (raw_renderer != NULL) {
		snprintf(renderer_buf, sizeof(renderer_buf), "%s", raw_renderer);
	}
	if (raw_version != NULL) {
		snprintf(version_buf, sizeof(version_buf), "%s", raw_version);
	}

	(void)eglMakeCurrent(g_egl_dpy, EGL_NO_SURFACE, EGL_NO_SURFACE, EGL_NO_CONTEXT);
	(void)eglDestroyContext(g_egl_dpy, probe);

	if (renderer_buf[0] == '\0' || version_buf[0] == '\0') {
		snprintf(err, err_len, "glGetString returned empty GL_RENDERER or GL_VERSION");
		return -1;
	}
	if (strstr(renderer_buf, "llvmpipe") != NULL ||
	    strstr(renderer_buf, "softpipe") != NULL ||
	    strstr(renderer_buf, "swrast") != NULL ||
	    strstr(renderer_buf, "Software") != NULL ||
	    strstr(renderer_buf, "Generic") != NULL) {
		snprintf(err, err_len, "software OpenGL renderer rejected: %s (%s)",
		         renderer_buf, version_buf);
		return -1;
	}

	/*
	 * EGL/GBM and the loaded GL driver must not retain a DRM primary,
	 * control, other render, or accel node descriptor. This validates the
	 * post-initialization descriptor state separately from the serving
	 * seccomp policy installed later by confine_apply.
	 */
	if (confine_validate_render_node_fds(g_drm_fd, err, err_len) != 0) {
		return -1;
	}

	snprintf(g_renderer_name, sizeof(g_renderer_name), "%s", renderer_buf);
	fprintf(stderr, "gvx-gpu-renderer: OpenGL: %s, %s (EGL %d.%d GBM render node)\n",
	        g_renderer_name, version_buf, egl_major, egl_minor);

	g_inited = true;
	return 0;
}

const char *gl_cgl_renderer(void)
{
	return g_renderer_name;
}

/*
 * Exposes the validated selected render-node fd to the Linux confinement
 * layer. gl_cgl_init opens and validates it as a DRM render node before any
 * seccomp filter is installed; the fd stays open for the process lifetime.
 */
int gl_cgl_linux_drm_fd(void)
{
	return g_drm_fd;
}

/*
 * Creates an EGL context for virglrenderer. The first non-shared context
 * becomes the root share context; shared sub-contexts share with it. The
 * requested version and profile are passed to EGL; a failed creation returns
 * NULL so virglrenderer can try a lower version, matching its own EGL winsys.
 */
virgl_renderer_gl_context gl_cgl_create_context(void *cookie,
                                                int scanout_idx,
                                                struct virgl_renderer_gl_ctx_param *param)
{
	(void)cookie;
	(void)scanout_idx;

	if (g_egl_dpy == EGL_NO_DISPLAY || g_egl_config == NULL || param == NULL) {
		return NULL;
	}
	if (g_live_contexts >= GL_CGL_MAX_CONTEXTS) {
		if (!g_cap_logged) {
			g_cap_logged = true;
			fprintf(stderr, "gvx-gpu-renderer: EGL context limit reached (%u)\n",
			        GL_CGL_MAX_CONTEXTS);
		}
		return NULL;
	}
	if (param->shared && g_root_ctx == EGL_NO_CONTEXT) {
		return NULL;
	}

	EGLContext share = param->shared ? g_root_ctx : EGL_NO_CONTEXT;

	EGLint attribs[EGL_CONTEXT_ATTRIBS];
	int n = 0;
	attribs[n++] = EGL_CONTEXT_MAJOR_VERSION;
	attribs[n++] = param->major_ver;
	attribs[n++] = EGL_CONTEXT_MINOR_VERSION;
	attribs[n++] = param->minor_ver;
	if (param->compat_ctx) {
		attribs[n++] = EGL_CONTEXT_OPENGL_PROFILE_MASK;
		attribs[n++] = EGL_CONTEXT_OPENGL_COMPATIBILITY_PROFILE_BIT;
	}
	attribs[n++] = EGL_NONE;

	EGLContext ctx = eglCreateContext(g_egl_dpy, g_egl_config, share, attribs);
	if (ctx == EGL_NO_CONTEXT) {
		return NULL;
	}

	if (!param->shared && g_root_ctx == EGL_NO_CONTEXT) {
		g_root_ctx = ctx;
	}
	g_live_contexts++;
	return (virgl_renderer_gl_context)ctx;
}

void gl_cgl_destroy_context(void *cookie, virgl_renderer_gl_context ctx)
{
	(void)cookie;
	if (ctx == NULL) {
		return;
	}
	EGLContext ectx = (EGLContext)ctx;
	if (eglGetCurrentContext() == ectx) {
		glFlush();
		(void)eglMakeCurrent(g_egl_dpy, EGL_NO_SURFACE, EGL_NO_SURFACE, EGL_NO_CONTEXT);
	}
	if (ectx == g_root_ctx) {
		g_root_ctx = EGL_NO_CONTEXT;
	}
	(void)eglDestroyContext(g_egl_dpy, ectx);
	if (g_live_contexts > 0) {
		g_live_contexts--;
	}
}

int gl_cgl_make_current(void *cookie, int scanout_idx, virgl_renderer_gl_context ctx)
{
	(void)cookie;
	(void)scanout_idx;

	/*
	 * vrend_renderer_create_sub_ctx ignores a failed create_gl_context and
	 * then calls make_current(NULL). Treat both a missing context and a
	 * failed bind as fatal instead of returning success without a context.
	 */
	if (ctx == NULL) {
		_exit(GVX_GPU_EXIT_INIT);
	}

	EGLContext ectx = (EGLContext)ctx;
	EGLContext cur = eglGetCurrentContext();
	if (cur != EGL_NO_CONTEXT && cur != ectx) {
		glFlush();
	}
	if (!eglMakeCurrent(g_egl_dpy, EGL_NO_SURFACE, EGL_NO_SURFACE, ectx)) {
		_exit(GVX_GPU_EXIT_INIT);
	}
	return 0;
}

uint32_t gl_cgl_live_contexts(void)
{
	return g_live_contexts;
}
