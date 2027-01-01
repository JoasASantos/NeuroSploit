/**
 * Language and stack awareness: what a project is written in, and how that kind of project is installed,
 * built, tested and run. A C++/CMake project, a Rust crate and a React app are built in different ways —
 * this is the one place that knows, used by the checks, the agents' run_command container, the planner
 * and agent prompts, the Preview's dev servers and the Code tab.
 *
 * Detection works per folder: the root and its first-level folders, so a repo with a React frontend and a
 * Go or Rust backend gets both. Every command here is a fixed string: nothing from the project's files is
 * interpolated into a shell command except names that pass a strict pattern.
 */

export interface DetectedStack {
  /** Stable id, e.g. "rust", "cpp-cmake", "node". */
  id: string;
  /** Human label with the framework, e.g. "Rust (Cargo) · Axum", "TypeScript · React + Vite". */
  label: string;
  /** Folder relative to the project root ('' = root). */
  dir: string;
  languages: string[];
  /** Docker image with the toolchain, for checks and run_command. */
  image: string;
  /** Install + build + test commands, run in `dir` (empty = nothing NeuroSploit knows how to check). */
  checks: string[];
  /** How to start it for the Preview, when it is something you run. */
  run?: { command: string; port?: number };
  /** Build and test commands to show people and agents (may differ from `checks`, e.g. without installs). */
  build?: string;
  test?: string;
  /** Conventions agents should follow for this stack. */
  guide: string;
}

type Files = { has: (p: string) => boolean; read: (p: string) => string | undefined; list: string[] };

export const IMAGES = {
  node: 'node:22-bookworm-slim',
  bun: 'oven/bun:1',
  deno: 'denoland/deno:latest',
  python: 'python:3.13-slim',
  go: 'golang:1.24-bookworm',
  rust: 'rust:slim',
  cpp: 'gcc:14',
  java: 'maven:3-eclipse-temurin-21',
  gradle: 'gradle:jdk21',
  dotnet: 'mcr.microsoft.com/dotnet/sdk:8.0',
  php: 'composer:2',
  ruby: 'ruby:3.3',
  swift: 'swift:6.0',
  dart: 'dart:stable',
  flutter: 'ghcr.io/cirruslabs/flutter:stable',
  elixir: 'elixir:1.17',
} as const;
export type Runtime = keyof typeof IMAGES;
/** Image key for a stack id (run_command's "runtime"). */
export const runtimeOf = (id: string): Runtime =>
  (({ 'cpp-cmake': 'cpp', 'cpp-make': 'cpp', 'cpp-meson': 'cpp', cpp: 'cpp', c: 'cpp', maven: 'java', gradle: 'gradle', android: 'gradle', flutter: 'flutter' } as Record<string, Runtime>)[id] ||
    (id in IMAGES ? (id as Runtime) : 'node'));

const SAFE = /^[A-Za-z0-9_.-]{1,60}$/;
const SKIP = new Set(['node_modules', '.git', 'dist', 'build', 'target', 'out', 'vendor', '.venv', 'venv', '__pycache__', '.next', 'coverage', 'bin', 'obj', '.gradle', '.idea', '.vscode', 'docs', 'doc', 'scripts', 'assets', 'public', 'static', 'test', 'tests']);
const has = (f: Files, dir: string, name: string) => f.has(dir ? `${dir}/${name}` : name);
const read = (f: Files, dir: string, name: string) => f.read(dir ? `${dir}/${name}` : name);
const filesIn = (f: Files, dir: string) => (dir ? f.list.filter((p) => p.startsWith(dir + '/')).map((p) => p.slice(dir.length + 1)) : f.list);
/** Loose source files that belong to this folder itself: at its top level or in its conventional folders — not in a sub-project (backend/, tools/…). */
const ownFiles = (f: Files, dir: string) => filesIn(f, dir).filter((p) => !p.includes('/') || /^(src|source|lib|include|tests?|app|cmd|internal|pkg)\//.test(p));
const json = (s?: string): any => {
  try {
    return JSON.parse(s || '');
  } catch {
    return null;
  }
};

function node(f: Files, dir: string): DetectedStack | null {
  const pkg = json(read(f, dir, 'package.json'));
  if (!pkg) return null;
  const deps = { ...pkg.dependencies, ...pkg.devDependencies };
  const scripts: Record<string, string> = pkg.scripts || {};
  const ts = !!deps.typescript || has(f, dir, 'tsconfig.json');
  const fw = [
    deps.next && 'Next.js',
    deps.nuxt && 'Nuxt',
    deps['@remix-run/react'] && 'Remix',
    deps.astro && 'Astro',
    deps['@sveltejs/kit'] ? 'SvelteKit' : deps.svelte && 'Svelte',
    deps['@angular/core'] && 'Angular',
    deps.vue && !deps.nuxt && 'Vue',
    deps['react-native'] ? 'React Native' : deps.react && !deps.next && !deps['@remix-run/react'] && 'React',
    deps.electron && 'Electron',
    deps['@nestjs/core'] && 'NestJS',
    deps.express && 'Express',
    deps.fastify && 'Fastify',
    deps.hono && 'Hono',
    deps.vite && 'Vite',
  ].filter(Boolean) as string[];
  const bun = has(f, dir, 'bun.lockb') || has(f, dir, 'bun.lock');
  const pm = bun ? 'bun' : has(f, dir, 'pnpm-lock.yaml') ? 'pnpm' : has(f, dir, 'yarn.lock') ? 'yarn' : 'npm';
  const install = pm === 'npm' ? (has(f, dir, 'package-lock.json') ? 'npm ci' : 'npm install') : pm === 'bun' ? 'bun install' : `corepack enable && ${pm} install`;
  const runS = (k: string) => (pm === 'npm' ? `npm run ${k}` : `${pm} run ${k}`);
  const checkScripts = ['typecheck', 'lint', 'test', 'build'].filter((k) => typeof scripts[k] === 'string');
  const checks = checkScripts.length ? [install, ...checkScripts.map(runS)] : ts && has(f, dir, 'tsconfig.json') ? [install, 'npx --yes tsc --noEmit'] : [];
  const devKey = scripts.dev ? 'dev' : scripts.start ? 'start' : scripts.serve ? 'serve' : null;
  const line = devKey ? String(scripts[devKey]) : '';
  const port = Number(line.match(/(?:--port|-p)[ =](\d{2,5})/)?.[1] || line.match(/PORT=(\d{2,5})/)?.[1]) || (deps.vite || deps['@sveltejs/kit'] ? 5173 : deps.next || deps['react-scripts'] || deps.express ? 3000 : deps.astro ? 4321 : deps['@angular/core'] ? 4200 : deps.nuxt ? 3000 : undefined);
  const lang = ts ? 'TypeScript' : 'JavaScript';
  const guide = [
    `${lang}${fw.length ? ` · ${fw.join(' + ')}` : ''}, package manager ${pm}. Add dependencies to package.json (exact versions as the project already pins them) and keep the lockfile in sync; never edit node_modules.`,
    ts ? 'Keep it type-safe: no `any` where a type is known; the project must pass `tsc --noEmit`.' : '',
    deps.react || deps['react-native'] ? 'React: function components and hooks, one component per file, props typed, state lifted only as far as needed.' : '',
    deps.next ? 'Next.js: follow the router the project uses (app/ or pages/); server components by default, "use client" only where needed.' : '',
    checkScripts.length ? `Checks run: ${checkScripts.map(runS).join(', ')}.` : '',
  ].filter(Boolean).join(' ');
  return {
    id: bun ? 'bun' : 'node',
    label: `${lang}${fw.length ? ` · ${fw.slice(0, 3).join(' + ')}` : ''}`,
    dir,
    languages: [lang],
    image: bun ? IMAGES.bun : IMAGES.node,
    checks,
    run: devKey ? { command: runS(devKey), port } : undefined,
    build: scripts.build ? runS('build') : undefined,
    test: scripts.test ? runS('test') : undefined,
    guide,
  };
}

function python(f: Files, dir: string): DetectedStack | null {
  const files = filesIn(f, dir);
  const py = ownFiles(f, dir).filter((p) => p.endsWith('.py'));
  const manifest = has(f, dir, 'pyproject.toml') || has(f, dir, 'requirements.txt') || has(f, dir, 'setup.py');
  if (!py.length && !manifest) return null;
  const pyproject = read(f, dir, 'pyproject.toml') || '';
  const reqs = (read(f, dir, 'requirements.txt') || '') + pyproject;
  const django = has(f, dir, 'manage.py');
  const fastapi = /fastapi/i.test(reqs) || py.some((p) => /FastAPI\(/.test(read(f, dir, p) || ''));
  const flask = !fastapi && (/flask/i.test(reqs) || py.some((p) => /Flask\(/.test(read(f, dir, p) || '')));
  const tests = py.some((p) => /(^|\/)(test_.*|.*_test)\.py$/.test(p));
  const checks = ['python -m compileall -q .'];
  if (tests) checks.push('python -m pip install pytest' + (has(f, dir, 'requirements.txt') ? ' -r requirements.txt' : ''), 'python -m pytest');
  const appFile = ['main.py', 'app.py'].find((n) => has(f, dir, n));
  const mod = appFile?.replace(/\.py$/, '');
  const fw = django ? 'Django' : fastapi ? 'FastAPI' : flask ? 'Flask' : '';
  return {
    id: 'python',
    label: `Python${fw ? ` · ${fw}` : ''}`,
    dir,
    languages: ['Python'],
    image: IMAGES.python,
    checks,
    run: django ? { command: 'python3 manage.py runserver 8000', port: 8000 } : fastapi && mod ? { command: `uvicorn ${mod}:app --reload --port 8000`, port: 8000 } : flask && mod ? { command: `python3 -m flask --app ${mod} run --port 5000`, port: 5000 } : undefined,
    test: tests ? 'python -m pytest' : undefined,
    guide: `Python${fw ? ` with ${fw}` : ''}. Follow PEP 8 and type hints; add dependencies to ${has(f, dir, 'pyproject.toml') ? 'pyproject.toml' : 'requirements.txt'} (pinned like the existing ones); tests with pytest in tests/ (test_*.py).${django ? ' Django: apps, models with migrations (makemigrations), settings in the settings module.' : ''}`,
  };
}

function rust(f: Files, dir: string): DetectedStack | null {
  const cargo = read(f, dir, 'Cargo.toml');
  if (cargo === undefined) return null;
  const fw = ['axum', 'actix-web', 'rocket', 'warp', 'tauri', 'bevy', 'tokio'].find((x) => new RegExp(`^\\s*${x}\\s*=`, 'm').test(cargo));
  const bin = has(f, dir, 'src/main.rs') || /\[\[bin\]\]/.test(cargo);
  const web = fw && ['axum', 'actix-web', 'rocket', 'warp'].includes(fw);
  return {
    id: 'rust',
    label: `Rust (Cargo)${fw ? ` · ${fw}` : ''}`,
    dir,
    languages: ['Rust'],
    image: IMAGES.rust,
    checks: ['cargo build --all-targets', 'cargo test'],
    run: bin ? { command: 'cargo run', port: web ? (fw === 'rocket' ? 8000 : fw === 'actix-web' ? 8080 : 3000) : undefined } : undefined,
    build: 'cargo build',
    test: 'cargo test',
    guide: 'Rust with Cargo. Dependencies go in Cargo.toml [dependencies]; code in src/ (main.rs for a binary, lib.rs for a library, modules as files under src/); unit tests in #[cfg(test)] mod tests next to the code, integration tests in tests/. Handle errors with Result and `?` (no unwrap() outside tests); the code must compile without warnings and pass `cargo test`.',
  };
}

function go(f: Files, dir: string): DetectedStack | null {
  const mod = read(f, dir, 'go.mod');
  if (mod === undefined) return null;
  const fw = ['gin-gonic/gin', 'labstack/echo', 'gofiber/fiber', 'go-chi/chi'].find((x) => mod.includes(x))?.split('/')[1];
  const main = filesIn(f, dir).some((p) => p.endsWith('.go') && /^package main\b/m.test(read(f, dir, p) || ''));
  return {
    id: 'go',
    label: `Go${fw ? ` · ${fw}` : ''}`,
    dir,
    languages: ['Go'],
    image: IMAGES.go,
    checks: ['go vet ./...', 'go build ./...', 'go test ./...'],
    run: main ? { command: 'go run .', port: fw || filesIn(f, dir).some((p) => /net\/http/.test(read(f, dir, p) || '')) ? 8080 : undefined } : undefined,
    build: 'go build ./...',
    test: 'go test ./...',
    guide: 'Go modules. Format with gofmt, return errors (wrap with fmt.Errorf("...: %w", err)), no panics for expected failures; tests in *_test.go next to the code, table-driven where it fits. Add dependencies with `go get` so go.mod and go.sum stay in sync.',
  };
}

function cpp(f: Files, dir: string): DetectedStack | null {
  const sources = ownFiles(f, dir).filter((p) => /\.(c|cc|cpp|cxx|h|hh|hpp|hxx|ixx)$/i.test(p));
  const cmake = read(f, dir, 'CMakeLists.txt');
  const meson = has(f, dir, 'meson.build');
  const make = read(f, dir, 'Makefile') ?? read(f, dir, 'makefile');
  if (cmake === undefined && !meson && (make === undefined || !sources.length) && !sources.length) return null;
  const isCpp = sources.some((p) => /\.(cc|cpp|cxx|hpp|hh|hxx|ixx)$/i.test(p)) || /\bCXX\b|project\([^)]*CXX/.test(cmake || '');
  const lang = isCpp ? 'C++' : 'C';
  const std = cmake?.match(/CMAKE_CXX_STANDARD\s+(\d+)/)?.[1];
  const exe = cmake?.match(/add_executable\s*\(\s*([A-Za-z0-9_.-]+)/)?.[1];
  const tests = /enable_testing|add_test|gtest|Catch2|doctest/i.test(cmake || '');
  const apt = 'apt-get update -qq >/dev/null && apt-get install -y -qq cmake ninja-build >/dev/null';
  if (cmake !== undefined) {
    return {
      id: 'cpp-cmake',
      label: `${lang} (CMake)${std ? ` · C++${std}` : ''}`,
      dir,
      languages: [lang],
      image: IMAGES.cpp,
      checks: [apt, 'cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Debug', 'cmake --build build', ...(tests ? ['ctest --test-dir build --output-on-failure'] : [])],
      run: exe && SAFE.test(exe) ? { command: `cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug && cmake --build build && ./build/${exe}` } : undefined,
      build: 'cmake -S . -B build && cmake --build build',
      test: tests ? 'ctest --test-dir build --output-on-failure' : undefined,
      guide: `${lang} with CMake${std ? ` (C++${std})` : ''}. Every new source file must be added to its target in CMakeLists.txt (add_executable / add_library), with headers in include/ and target_include_directories / target_link_libraries for dependencies (prefer find_package or FetchContent). Build out of source in build/. ${isCpp ? 'Modern C++: RAII and smart pointers instead of new/delete, const-correctness, std::string_view/span, no undefined behaviour; compile clean with -Wall -Wextra.' : 'C: check every allocation and return value, free what you allocate, no buffer overflows; compile clean with -Wall -Wextra.'}${tests ? ' Tests are registered with add_test / the test framework already used.' : ''}`,
    };
  }
  if (meson) {
    return {
      id: 'cpp-meson', label: `${lang} (Meson)`, dir, languages: [lang], image: IMAGES.cpp,
      checks: ['apt-get update -qq >/dev/null && apt-get install -y -qq meson ninja-build >/dev/null', 'meson setup build', 'meson compile -C build', 'meson test -C build'],
      build: 'meson setup build && meson compile -C build', test: 'meson test -C build',
      guide: `${lang} with Meson: list new sources in meson.build; build in build/.`,
    };
  }
  if (make !== undefined) {
    const testTarget = /^test\s*:/m.test(make);
    return {
      id: 'cpp-make', label: `${lang} (Make)`, dir, languages: [lang], image: IMAGES.cpp,
      checks: ['make', ...(testTarget ? ['make test'] : [])],
      build: 'make', test: testTarget ? 'make test' : undefined,
      guide: `${lang} with a Makefile: add new sources to the Makefile's source list and keep its compiler flags (-Wall -Wextra). ${isCpp ? 'Modern C++, RAII, no raw new/delete.' : 'Check allocations and return values.'}`,
    };
  }
  // Loose sources with no build system: a syntax and warnings check of every file.
  const compiler = isCpp ? 'g++ -std=c++20' : 'gcc -std=c17';
  return {
    id: isCpp ? 'cpp' : 'c', label: lang, dir, languages: [lang], image: IMAGES.cpp,
    checks: [`find . -name '*.${isCpp ? 'cpp' : 'c'}' -not -path './build/*' -print0 | xargs -0 -r ${compiler} -Wall -Wextra -fsyntax-only -I. -Iinclude`],
    build: `${compiler} -Wall -Wextra -o app *.${isCpp ? 'cpp' : 'c'}`,
    guide: `${lang} without a build system yet: when the project grows past a single file, add a CMakeLists.txt. ${isCpp ? 'Modern C++20, RAII, smart pointers.' : 'C17, check every allocation.'}`,
  };
}

function jvm(f: Files, dir: string): DetectedStack | null {
  const pom = read(f, dir, 'pom.xml');
  const gradle = read(f, dir, 'build.gradle.kts') ?? read(f, dir, 'build.gradle');
  if (pom === undefined && gradle === undefined) return null;
  const src = (pom || '') + (gradle || '');
  const kotlin = /kotlin/i.test(src) || filesIn(f, dir).some((p) => p.endsWith('.kt'));
  const spring = /spring-boot/i.test(src);
  const android = /com\.android\.(application|library)/.test(src);
  const lang = kotlin ? 'Kotlin' : 'Java';
  if (pom !== undefined) {
    return {
      id: 'maven', label: `${lang} (Maven)${spring ? ' · Spring Boot' : ''}`, dir, languages: [lang], image: IMAGES.java,
      checks: ['mvn -B -q -DskipTests=false verify'],
      run: spring ? { command: 'mvn -q spring-boot:run', port: 8080 } : undefined,
      build: 'mvn -B package', test: 'mvn -B test',
      guide: `${lang} with Maven: dependencies in pom.xml, code in src/main/${kotlin ? 'kotlin' : 'java'} under the existing package, tests in src/test with JUnit 5.${spring ? ' Spring Boot: constructor injection, @RestController / @Service / @Repository layers, configuration in application.properties/yml.' : ''}`,
    };
  }
  const wrapper = has(f, dir, 'gradlew') ? './gradlew' : 'gradle';
  return {
    id: android ? 'android' : 'gradle',
    label: `${lang} (Gradle)${android ? ' · Android' : spring ? ' · Spring Boot' : ''}`,
    dir, languages: [lang], image: IMAGES.gradle,
    // Android builds need the Android SDK, which the check container does not have.
    checks: android ? [] : [`${wrapper === './gradlew' ? 'chmod +x gradlew && ' : ''}${wrapper} build --no-daemon -q`],
    run: spring ? { command: `${wrapper} bootRun`, port: 8080 } : undefined,
    build: `${wrapper} build`, test: `${wrapper} test`,
    guide: `${lang} with Gradle${android ? ' (Android: Jetpack/Compose conventions, resources in res/, no blocking work on the main thread)' : ''}: dependencies in ${gradle?.includes('plugins {') ? 'the dependencies block' : 'build.gradle'}, code under src/main, tests under src/test (JUnit 5).${spring ? ' Spring Boot: constructor injection, layered controllers/services/repositories.' : ''}`,
  };
}

function dotnet(f: Files, dir: string): DetectedStack | null {
  const proj = filesIn(f, dir).find((p) => /\.(csproj|fsproj|sln)$/.test(p) && !p.includes('/'));
  if (!proj) return null;
  const all = filesIn(f, dir).filter((p) => /\.(cs|fs)proj$/.test(p)).map((p) => read(f, dir, p) || '').join('\n');
  const web = /Microsoft\.NET\.Sdk\.Web/.test(all);
  const tests = /xunit|nunit|MSTest/i.test(all);
  const fs_ = proj.endsWith('.fsproj');
  return {
    id: 'dotnet', label: `${fs_ ? 'F#' : 'C#'} (.NET)${web ? ' · ASP.NET Core' : ''}`, dir, languages: [fs_ ? 'F#' : 'C#'], image: IMAGES.dotnet,
    checks: ['dotnet build -nologo -warnaserror:false', ...(tests ? ['dotnet test -nologo'] : [])],
    run: { command: 'dotnet run', port: web ? 5000 : undefined },
    build: 'dotnet build', test: tests ? 'dotnet test' : undefined,
    guide: `${fs_ ? 'F#' : 'C#'} on .NET: packages via <PackageReference> in the project file, nullable reference types respected, async/await end to end${web ? ', ASP.NET Core with dependency injection registered in Program.cs' : ''}; tests in the existing test project.`,
  };
}

function php(f: Files, dir: string): DetectedStack | null {
  const composer = json(read(f, dir, 'composer.json'));
  if (!composer) return null;
  const laravel = has(f, dir, 'artisan');
  return {
    id: 'php', label: `PHP (Composer)${laravel ? ' · Laravel' : composer.require?.['symfony/framework-bundle'] ? ' · Symfony' : ''}`, dir, languages: ['PHP'], image: IMAGES.php,
    checks: ['composer install --no-interaction --no-progress -q', composer.scripts?.test ? 'composer test' : "find . -name '*.php' -not -path './vendor/*' -print0 | xargs -0 -r -n1 php -l >/dev/null"],
    run: laravel ? { command: 'php artisan serve --port 8000', port: 8000 } : undefined,
    test: composer.scripts?.test ? 'composer test' : undefined,
    guide: `PHP with Composer${laravel ? ' and Laravel (Eloquent models, migrations, controllers, routes in routes/)' : ''}: PSR-12 style, strict_types, PSR-4 autoloading as composer.json declares; tests with PHPUnit.`,
  };
}

function ruby(f: Files, dir: string): DetectedStack | null {
  const gemfile = read(f, dir, 'Gemfile');
  if (gemfile === undefined) return null;
  const rails = has(f, dir, 'config/application.rb') || /gem ['"]rails['"]/.test(gemfile);
  const rspec = has(f, dir, '.rspec') || filesIn(f, dir).some((p) => p.startsWith('spec/'));
  return {
    id: 'ruby', label: `Ruby${rails ? ' · Rails' : ''}`, dir, languages: ['Ruby'], image: IMAGES.ruby,
    checks: ['bundle install --quiet', rspec ? 'bundle exec rspec' : rails ? 'bin/rails test' : "find . -name '*.rb' -not -path './vendor/*' -print0 | xargs -0 -r -n1 ruby -c >/dev/null"],
    run: rails ? { command: 'bin/rails server -p 3000', port: 3000 } : undefined,
    test: rspec ? 'bundle exec rspec' : rails ? 'bin/rails test' : undefined,
    guide: `Ruby${rails ? ' on Rails (conventions over configuration: models, migrations, controllers, views; strong parameters)' : ''}: gems in the Gemfile, tests with ${rspec ? 'RSpec in spec/' : 'Minitest'}.`,
  };
}

function swift(f: Files, dir: string): DetectedStack | null {
  if (!has(f, dir, 'Package.swift')) return null;
  return {
    id: 'swift', label: 'Swift (SwiftPM)', dir, languages: ['Swift'], image: IMAGES.swift,
    checks: ['swift build', 'swift test'], build: 'swift build', test: 'swift test', run: { command: 'swift run' },
    guide: 'Swift Package Manager: targets and dependencies in Package.swift, sources in Sources/<Target>, tests in Tests/ with XCTest or Swift Testing; value types and async/await.',
  };
}

function dart(f: Files, dir: string): DetectedStack | null {
  const pub = read(f, dir, 'pubspec.yaml');
  if (pub === undefined) return null;
  const flutter = /^\s*flutter\s*:/m.test(pub);
  const tool = flutter ? 'flutter' : 'dart';
  return {
    id: flutter ? 'flutter' : 'dart', label: flutter ? 'Dart · Flutter' : 'Dart', dir, languages: ['Dart'], image: flutter ? IMAGES.flutter : IMAGES.dart,
    checks: [`${tool} pub get`, `${tool} analyze`, ...(filesIn(f, dir).some((p) => p.startsWith('test/')) ? [`${tool} test`] : [])],
    run: flutter ? { command: 'flutter run -d web-server --web-port 8686', port: 8686 } : undefined,
    test: `${tool} test`,
    guide: flutter ? 'Flutter: widgets in lib/ (small, const constructors), state management as the project already does, packages in pubspec.yaml, widget tests in test/.' : 'Dart: packages in pubspec.yaml, code in lib/, tests in test/.',
  };
}

function elixir(f: Files, dir: string): DetectedStack | null {
  const mix = read(f, dir, 'mix.exs');
  if (mix === undefined) return null;
  const phoenix = /:phoenix\b/.test(mix);
  return {
    id: 'elixir', label: `Elixir (Mix)${phoenix ? ' · Phoenix' : ''}`, dir, languages: ['Elixir'], image: IMAGES.elixir,
    checks: ['mix local.hex --force >/dev/null && mix local.rebar --force >/dev/null', 'mix deps.get', 'mix compile --warnings-as-errors', 'mix test'],
    run: phoenix ? { command: 'mix phx.server', port: 4000 } : undefined, test: 'mix test',
    guide: `Elixir with Mix${phoenix ? ' and Phoenix (contexts, controllers/LiveView, Ecto schemas and migrations)' : ''}: pattern matching and {:ok, _}/{:error, _} tuples; tests with ExUnit in test/.`,
  };
}

function deno(f: Files, dir: string): DetectedStack | null {
  const cfg = json(read(f, dir, 'deno.json') ?? read(f, dir, 'deno.jsonc'));
  if (!cfg) return null;
  const task = cfg.tasks?.dev ? 'dev' : cfg.tasks?.start ? 'start' : null;
  return {
    id: 'deno', label: 'TypeScript · Deno', dir, languages: ['TypeScript'], image: IMAGES.deno,
    checks: ['deno lint', 'deno check .', 'deno test --allow-all'], run: task ? { command: `deno task ${task}` } : undefined, test: 'deno test',
    guide: 'Deno: imports via deno.json imports map / jsr: / npm: specifiers, permissions explicit, tests with Deno.test.',
  };
}

function staticSite(f: Files, dir: string): DetectedStack | null {
  if (!has(f, dir, 'index.html')) return null;
  return {
    id: 'static', label: 'HTML / CSS / JavaScript', dir, languages: ['HTML', 'CSS', 'JavaScript'], image: IMAGES.node,
    checks: [], run: { command: 'python3 -m http.server 8080 --bind 127.0.0.1', port: 8080 },
    guide: 'A static site: semantic HTML, CSS in stylesheets, plain JavaScript modules; every local asset the page links must exist.',
  };
}

const DETECTORS = [rust, go, cpp, jvm, dotnet, php, ruby, swift, dart, elixir, deno, node, python];

/** The stack of one folder: the first detector that recognises it (a manifest beats loose files). */
function detectIn(f: Files, dir: string): DetectedStack | null {
  for (const d of DETECTORS) {
    const s = d(f, dir);
    if (s) return s;
  }
  return null;
}

/** Stacks in a project: the root's, then those of its first-level folders (frontend/, backend/, apps/x…). */
export function detectStacks(input: Map<string, string> | { list: string[]; read: (p: string) => string | undefined }): DetectedStack[] {
  const f: Files = input instanceof Map ? { list: [...input.keys()], read: (p) => input.get(p), has: (p) => input.has(p) } : { list: input.list, read: input.read, has: (p) => input.list.includes(p) };
  const out: DetectedStack[] = [];
  const root = detectIn(f, '');
  if (root) out.push(root);
  const workspaces = root && root.id === 'node' && json(f.read('package.json'))?.workspaces;
  const dirs = new Set<string>();
  for (const p of f.list) {
    const parts = p.split('/');
    if (parts.length < 2 || SKIP.has(parts[0]) || parts[0].startsWith('.')) continue;
    dirs.add(parts[0]);
    // Monorepo layouts: apps/web, packages/api, services/x.
    if (['apps', 'packages', 'services', 'crates', 'cmd'].includes(parts[0]) && parts.length >= 3) dirs.add(`${parts[0]}/${parts[1]}`);
  }
  for (const dir of [...dirs].sort()) {
    const s = detectIn(f, dir);
    if (!s || (s.id === 'python' && !has(f, dir, 'pyproject.toml') && !has(f, dir, 'requirements.txt') && !has(f, dir, 'manage.py') && !s.run)) continue;
    if (workspaces && s.id === 'node') continue; // npm/pnpm/yarn workspaces are built from the root
    if (root && s.id === root.id && ['cpp', 'c', 'python'].includes(s.id)) continue; // loose files of the root's own language
    out.push(s);
  }
  if (!out.length) {
    const site = staticSite(f, '');
    if (site) out.push(site);
  }
  return out;
}

/** For prompts: what the project is written in and how it is built, tested and run. */
export function stackSummary(stacks: DetectedStack[]): string {
  if (!stacks.length) return '';
  return stacks
    .map((s) => {
      const where = s.dir ? `${s.dir}/` : 'root';
      const cmds = [s.build && `build: \`${s.build}\``, s.test && `test: \`${s.test}\``, s.run && `run: \`${s.run.command}\``].filter(Boolean).join(', ');
      return `- ${where}: ${s.label}${cmds ? ` — ${cmds}` : ''}.\n  ${s.guide}`;
    })
    .join('\n');
}
