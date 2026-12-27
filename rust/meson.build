# SPDX-License-Identifier: GPL-3.0-only
# -Drust=true: cipher-gtk, installed under the name that the desktop file
# starts, and cipher-proxy beside it, which is where the application looks for
# the program to register with browsers. data/ and po/ install the rest.
cargo = find_program('cargo')
prefix = get_option('prefix')

cargo_env = environment()
cargo_env.set('CIPHER_PROFILE', profile == 'Devel' ? 'development' : 'default')
# Where data/ and po/ put the schema and the translations.
cargo_env.set('CIPHER_SCHEMA_DIR', prefix / 'share' / 'glib-2.0' / 'schemas')
cargo_env.set(
  'CIPHER_LOCALEDIR',
  prefix / get_option('datadir') / 'locale',
)
# The same smart card module as gsecrets/const.py.in names.
cargo_env.set(
  'PKCS11_LIB',
  prefix / get_option('libdir') / 'opensc-pkcs11.so',
)

cargo_args = []
if get_option('cargo_offline')
  cargo_args += '--offline'
endif

custom_target(
  'cargo',
  output: [binary_name, 'cipher-proxy'],
  command: [
    find_program('meson-cargo.sh'),
    cargo,
    meson.current_source_dir(),
    meson.current_build_dir() / 'target',
    '@OUTPUT0@',
    '@OUTPUT1@',
    cargo_args,
  ],
  env: cargo_env,
  # Only cargo knows whether anything has changed.
  build_always_stale: true,
  build_by_default: true,
  console: true,
  install: true,
  install_dir: [bindir, bindir],
  install_mode: 'rwxr-xr-x',
)
