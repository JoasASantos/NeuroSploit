import './helpers.ts';
import assert from 'node:assert/strict';
import { test } from 'node:test';

const { detectStacks, stackSummary, runtimeOf } = await import('../src/engine/stacks.ts');
const { checkPlans } = await import('../src/engine/validation.ts');

const m = (o: Record<string, string>) => new Map(Object.entries(o));

test('C++ with CMake: built with cmake in a gcc image, its executable run, tests with ctest', () => {
  const [s] = detectStacks(m({
    'CMakeLists.txt': 'cmake_minimum_required(VERSION 3.20)\nproject(app CXX)\nset(CMAKE_CXX_STANDARD 20)\nadd_executable(app src/main.cpp)\nenable_testing()\nadd_test(NAME t COMMAND app --self-test)',
    'src/main.cpp': 'int main(){}',
    'include/app.hpp': '#pragma once',
  }));
  assert.equal(s.id, 'cpp-cmake');
  assert.equal(s.label, 'C++ (CMake) · C++20');
  assert.equal(runtimeOf(s.id), 'cpp');
  assert.ok(s.checks.some((c) => c.startsWith('cmake --build')));
  assert.ok(s.checks.includes('ctest --test-dir build --output-on-failure'));
  assert.match(s.run!.command, /\.\/build\/app$/);
  assert.match(s.guide, /CMakeLists\.txt/);
});

test('plain C files, a Makefile project, and a Rust crate with Axum', () => {
  assert.equal(detectStacks(m({ 'main.c': 'int main(){}' }))[0].id, 'c');
  const make = detectStacks(m({ Makefile: 'all:\n\tcc main.c\ntest:\n\t./a.out', 'main.c': '' }))[0];
  assert.deepEqual(make.checks, ['make', 'make test']);
  const r = detectStacks(m({ 'Cargo.toml': '[package]\nname="x"\n[dependencies]\naxum = "0.8"\n', 'src/main.rs': 'fn main(){}' }))[0];
  assert.equal(r.label, 'Rust (Cargo) · axum');
  assert.equal(r.run?.command, 'cargo run');
  assert.equal(r.run?.port, 3000);
});

test('Java/Kotlin, .NET, PHP, Ruby, Swift, Dart, Elixir and Go are each recognised with their own toolchain', () => {
  const one = (files: Record<string, string>) => detectStacks(m(files))[0];
  assert.equal(one({ 'pom.xml': '<artifactId>spring-boot-starter-web</artifactId>' }).label, 'Java (Maven) · Spring Boot');
  assert.equal(one({ 'build.gradle.kts': 'plugins { kotlin("jvm") }', 'gradlew': '' }).checks[0], 'chmod +x gradlew && ./gradlew build --no-daemon -q');
  assert.deepEqual(one({ 'build.gradle': "plugins { id 'com.android.application' }" }).checks, [], 'Android needs the SDK: not checked in the container');
  assert.equal(one({ 'Api.csproj': '<Project Sdk="Microsoft.NET.Sdk.Web"></Project>' }).label, 'C# (.NET) · ASP.NET Core');
  assert.equal(one({ 'composer.json': '{}', artisan: '' }).run?.command, 'php artisan serve --port 8000');
  assert.equal(one({ Gemfile: "gem 'rails'", 'config/application.rb': '' }).label, 'Ruby · Rails');
  assert.equal(one({ 'Package.swift': '' }).image, 'swift:6.0');
  assert.equal(one({ 'pubspec.yaml': 'name: a\nflutter:\n  uses-material-design: true' }).id, 'flutter');
  assert.equal(one({ 'mix.exs': 'defp deps, do: [{:phoenix, "~> 1.7"}]' }).run?.port, 4000);
  assert.deepEqual(one({ 'go.mod': 'module x\nrequire github.com/gin-gonic/gin v1', 'main.go': 'package main' }).run, { command: 'go run .', port: 8080 });
});

test('a repo with a React frontend and a Rust backend gets two stacks, checked separately', () => {
  const files = m({
    'README.md': '',
    'frontend/package.json': JSON.stringify({ scripts: { dev: 'vite', build: 'vite build' }, dependencies: { react: '19' }, devDependencies: { vite: '7', typescript: '5' } }),
    'frontend/src/App.tsx': '',
    'backend/Cargo.toml': '[package]\nname="api"\n[dependencies]\naxum="0.8"',
    'backend/src/main.rs': 'fn main(){}',
  });
  const stacks = detectStacks(files);
  assert.deepEqual(stacks.map((s) => [s.dir, s.id]), [['backend', 'rust'], ['frontend', 'node']]);
  assert.equal(stacks[1].label, 'TypeScript · React + Vite');
  const plans = checkPlans(files);
  assert.deepEqual(plans.map((p) => [p.dir, p.runtime]), [['backend', 'rust'], ['frontend', 'node']]);
  const summary = stackSummary(stacks);
  assert.match(summary, /backend\/: Rust \(Cargo\)/);
  assert.match(summary, /frontend\/: TypeScript · React \+ Vite/);
});

test('npm workspaces are built from the root; a folder name that is not safe is never put in a command', () => {
  const ws = m({ 'package.json': JSON.stringify({ workspaces: ['packages/*'], scripts: { build: 'tsc -b' } }), 'packages/a/package.json': JSON.stringify({ scripts: { build: 'tsc' } }) });
  assert.deepEqual(detectStacks(ws).map((s) => s.dir), ['']);
  const evil = m({ 'a;rm -rf x/Cargo.toml': '[package]', 'a;rm -rf x/src/main.rs': '' });
  assert.deepEqual(checkPlans(evil), []);
});
