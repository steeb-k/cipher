conf = configuration_data()

conf.set('APPID', application_id)
conf.set('GETTEXT_PACKAGE', meson.project_name())
conf.set(
  'LOCALE_DIR',
  join_paths(get_option('prefix'), get_option('datadir'), 'locale'),
)
conf.set('NAME', project_name)
conf.set('PYTHON', python_bin.full_path())
conf.set('DATA_DIR', DATA_DIR)
conf.set('BINDIR', bindir)
conf.set('PROFILE', profile)
conf.set('APPID', application_id)
conf.set(
  'PKCS11_LIB',
  join_paths(get_option('prefix'), get_option('libdir'), 'opensc-pkcs11.so'),
)
conf.set('VERSION', meson.project_version())

configure_file(
  input: 'const.py.in',
  output: 'const.py',
  configuration: conf,
  install_dir: join_paths(python_dir, 'gsecrets'),
  install: true,
)

main_conf = configuration_data()
main_conf.set('PYTHON', python_bin.full_path())
configure_file(
  input: 'main.py.in',
  output: binary_name,
  configuration: conf,
  install_dir: bindir,
  install: true,
)

# The native messaging host a browser starts to reach Cipher. Installed beside
# the application so that an installed Cipher, the Flatpak included, can
# register it with the browser itself; see gsecrets/browser/native_host.py.
install_data(
  join_paths(meson.project_source_root(), 'tools', 'cipher-proxy'),
  install_dir: bindir,
  install_mode: 'rwxr-xr-x',
)

install_subdir(
  meson.current_source_dir(),
  exclude_directories: ['.mypy_cache', '__pycache__'],
  exclude_files: ['main.py.in', 'const.py.in', 'meson.build'],
  install_dir: python_dir,
)
