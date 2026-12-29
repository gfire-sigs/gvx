project('gvx-gpu-renderer', 'c',
  version: '0.1.0',
  meson_version: '>= 1.3.0',
  default_options: [
    'c_std=c11',
    'warning_level=2',
    'werror=true',
    'buildtype=release',
    'default_library=static',
    'b_ndebug=if-release',
  ])

host_sys = host_machine.system()
host_cpu = host_machine.cpu_family()
is_darwin_arm64 = host_sys == 'darwin' and host_cpu == 'aarch64'
is_linux = host_sys == 'linux' and (host_cpu == 'x86_64' or host_cpu == 'aarch64')

if not is_darwin_arm64 and not is_linux
  error('gvx-gpu-renderer builds only for darwin/arm64 and linux/{x86_64,aarch64}; got ' +
        host_sys + '/' + host_cpu)
endif

build_info = get_option('build_info')
if build_info.substring(55) != ''
  error('build_info is longer than 55 bytes')
endif

# Sources shared by the macOS and Linux workers. Platform files provide the GL
# backend, bundle, watchdog, and confinement entry points.
common_sources = [
  'src/main.c',
  'src/server.c',
  'src/wire.c',
  'src/selftest.c',
  'src/confine_checks.c',
  'src/virgl_res.c',
]

warning_args = [
  '-Wshadow', '-Wstrict-prototypes', '-Wmissing-prototypes', '-Wvla', '-Wformat=2',
]

if is_darwin_arm64
  # Build the renderer binary and its static virglrenderer objects for macOS 26.0
  # so main() always launches and runs check_macos_version() before dlopen.
  add_global_arguments('-mmacosx-version-min=26.0', language: 'c')

  vk_inc = get_option('vulkan_include_dir')
  if vk_inc == ''
    error('set -Dvulkan_include_dir (scripts/gpu/build-renderer.sh does this)')
  endif
  min_macos = get_option('min_macos')
  if min_macos == ''
    error('set -Dmin_macos (scripts/gpu/build-renderer.sh does this)')
  endif

  virgl = subproject('virglrenderer', default_options: [
    'venus=true', 'vrend=true', 'platforms=',
    'render-server-mode=thread', 'render-server-worker=thread',
    'tests=false', 'video=false', 'tracing=none',
    'default_library=static', 'werror=false',
  ])

  virgl_dep = virgl.get_variable('libvirglrenderer_dep').partial_dependency(
    compile_args: true,
    link_args: true,
    links: true,
    includes: true,
  )

  opengl_dep = dependency('appleframeworks', modules: ['OpenGL'])

  executable('gvx-gpu-renderer',
    common_sources + [
      'src/bundle_darwin.c', 'src/confine_darwin.c', 'src/vk_probe.c',
      'src/watchdog_darwin.c', 'src/gl_cgl_darwin.c',
    ],
    include_directories: include_directories('.', 'selftest', is_system: false),
    c_args: [
      '-mmacosx-version-min=26.0',
      '-D_DARWIN_C_SOURCE',
      '-DVK_NO_PROTOTYPES',
      '-DGL_SILENCE_DEPRECATION',
      '-DGVX_RENDERER_VERSION="' + meson.project_version() + '"',
      '-DGVX_RENDERER_BUILD_INFO="' + build_info + '"',
      '-DGVX_RENDERER_MIN_MACOS="' + min_macos + '"',
      '-I' + vk_inc,
    ] + warning_args,
    link_args: ['-mmacosx-version-min=26.0'],
    dependencies: [virgl_dep, dependency('threads'), opengl_dep],
    build_rpath: '@executable_path/../lib',
    install_rpath: '@executable_path/../lib',
    install: false)

  driver_lib = get_option('driver_lib')
  if driver_lib == ''
    error('set -Ddriver_lib (scripts/gpu/build-renderer.sh does this)')
  endif
  shared_library('vulkan', 'src/vulkan_shim.c',
    c_args: ['-mmacosx-version-min=' + min_macos, '-DVK_NO_PROTOTYPES', '-fvisibility=hidden', '-I' + vk_inc],
    link_args: ['-mmacosx-version-min=' + min_macos, driver_lib],
    name_suffix: 'dylib',
    install: false)
else
  # Linux VirGL-only EGL/GBM worker. No Venus, no video, no software fallback.
  #
  # Confinement is mandatory and always built: src/confine_linux.c implements
  # confine_apply() as a strict seccomp-BPF allowlist. The filter uses raw BPF
  # plus kernel/libc headers, so it needs no extra pkg-config dependency.
  confine_linux_src = 'src/confine_linux.c'

  # platforms= disables virglrenderer's own EGL/GLX winsys. The worker supplies
  # the GL contexts through the create_gl_context/destroy/make_current
  # callbacks (EGL/GBM in egl_gbm_linux.c), matching the macOS CGL model.
  virgl = subproject('virglrenderer', default_options: [
    'venus=false', 'vrend=true', 'platforms=',
    'tests=false', 'video=false', 'tracing=none',
    'default_library=static', 'werror=false',
  ])

  virgl_dep = virgl.get_variable('libvirglrenderer_dep').partial_dependency(
    compile_args: true,
    link_args: true,
    links: true,
    includes: true,
  )

  egl_dep = dependency('egl')
  gbm_dep = dependency('gbm')
  epoxy_dep = dependency('epoxy')
  threads_dep = dependency('threads')

  executable('gvx-gpu-renderer',
    common_sources + [
      'src/egl_gbm_linux.c',
      'src/watchdog_linux.c',
      confine_linux_src,
    ],
    include_directories: include_directories('.', 'selftest', is_system: false),
    c_args: [
      '-D_GNU_SOURCE',
      '-DGVX_RENDERER_VERSION="' + meson.project_version() + '"',
      '-DGVX_RENDERER_BUILD_INFO="' + build_info + '"',
    ] + warning_args,
    dependencies: [virgl_dep, epoxy_dep, egl_dep, gbm_dep, threads_dep],
    install: false)

  # Standalone seccomp selftest for confine_linux.c: pthreads and local
  # includes only, no virglrenderer/EGL/GBM. The sources self-define
  # _GNU_SOURCE, so do not pass -D_GNU_SOURCE: the test's unguarded #define
  # redefines the command-line macro and fails under werror.
  confine_test_exe = executable('confine_linux_test',
    ['selftest/confine_linux_test.c', confine_linux_src],
    include_directories: include_directories('.', is_system: false),
    c_args: warning_args,
    dependencies: [threads_dep],
    install: false)

  test('confine-linux-seccomp', confine_test_exe, timeout: 60)

  # GPU-free watchdog test for the pinned /proc/self/status VmHWM metric.
  # It links only the watchdog and threads; virglrenderer contributes only
  # header include paths through renderer.h.
  virgl_headers_dep = virgl.get_variable('libvirglrenderer_dep').partial_dependency(
    compile_args: true,
    includes: true,
  )
  watchdog_test_exe = executable('watchdog_linux_test',
    ['selftest/watchdog_linux_test.c', 'src/watchdog_linux.c'],
    include_directories: include_directories('.', is_system: false),
    c_args: warning_args,
    dependencies: [threads_dep, virgl_headers_dep],
    install: false)

  test('watchdog-linux-memory', watchdog_test_exe, timeout: 60)

  # GPU-free EGL/GBM callback failure test. It needs no render node.
  egl_gbm_test_exe = executable('egl_gbm_linux_test',
    ['selftest/egl_gbm_linux_test.c', 'src/egl_gbm_linux.c'],
    include_directories: include_directories('.', is_system: false),
    c_args: ['-D_GNU_SOURCE'] + warning_args,
    dependencies: [virgl_headers_dep, egl_dep, gbm_dep, epoxy_dep],
    install: false)

  test('egl-gbm-linux', egl_gbm_test_exe, timeout: 10)
endif
