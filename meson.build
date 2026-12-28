project(
  'secrets',
  version: '0.10.0',
  meson_version: '>= 1.7',
  license: 'GPL-3.0-only',
)
i18n = import('i18n')
python = import('python')
gnome = import('gnome')

project_id = 'io.github.steeb_k.Cipher'
project_name = 'Cipher'
# Executable name. Referenced by gsecrets/meson.build and the desktop entry,
# so the two can never disagree about what to launch.
binary_name = 'cipher'

# The Rust rewrite, in rust/, built and installed in place of gsecrets/. data/
# and po/ are the same for both.
rust = get_option('rust')

message('Looking for dependencies')
if not rust
  # We need pykeepass>=4.1.1 and pyotp>=2.4.0.
  python_bin = python.find_installation(
    'python3',
    modules: [
      'pykeepass',
      'pyotp',
      'validators',
      'zxcvbn_rs_py',
      'PyKCS11',
      'yubico',
      'nacl',
      'lxml',
    ],
  )
  if not python_bin.found()
    error('No valid python3 binary found')
  else
    message('Found python3 binary')
  endif

  if not python_bin.language_version().version_compare('>= 3.8')
    error('Python 3.8 or newer is required.')
  endif

  dependency('gobject-introspection-1.0', version: '>=1.66.0')
  dependency('pygobject-3.0', version: '>= 3.52')

  python_dir = python_bin.get_install_dir()
endif

dependency('glib-2.0', version: '>= 2.73.1')
dependency('gio-2.0', version: '>= 2.66')
dependency('gtk4', version: rust ? '>=4.16' : '>=4.15.3')
dependency('libadwaita-1', version: '>=1.8.beta')
dependency('gtksourceview-5', version: '>= 5.0')

DATA_DIR = join_paths(
  get_option('prefix'),
  get_option('datadir'),
  meson.project_name(),
)
bindir = join_paths(get_option('prefix'), get_option('bindir'))


# Profiles
application_id = project_id
if get_option('profile') == 'development'
  profile = 'Devel'
  application_id = '@0@.Devel'.format(application_id)
  version = ''.join(
    [
      run_command('git', 'describe', '--long', '--tags', check: false).stdout().strip(),
    ],
  )
else
  profile = ''
  version = meson.project_version()
endif

top_source_dir = meson.current_source_dir()
gettext_package = meson.project_name()

subdir('data')
subdir('po')
if rust
  subdir('rust')
else
  subdir('gsecrets')
  subdir('tests')
endif

gnome.post_install(
  gtk_update_icon_cache: true,
  glib_compile_schemas: true,
  update_desktop_database: true,
  update_mime_database: true,
)
