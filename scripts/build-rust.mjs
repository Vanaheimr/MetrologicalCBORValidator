// Builds the Rust part of the second opinion page as WebAssembly, together with
// the licence notices of the crates in it. webpack puts both into
// second-opinion.js, so run this first.

import { execFileSync } from 'node:child_process';
import { mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const TARGET = 'wasm32-unknown-unknown';
const crate = fileURLToPath(new URL('../rust/second-opinion', import.meta.url));
const manifest = join(crate, 'Cargo.toml');
const cargoHome = process.env.CARGO_HOME ?? join(homedir(), '.cargo');

const flags = [
    '--cfg',
    'getrandom_backend="custom"',
    // Panic messages name source files. Keep the folders of this computer out of them.
    `--remap-path-prefix=${cargoHome}=cargo`,
    `--remap-path-prefix=${crate}=second-opinion`,
];

function cargo(args, options) {
    try {
        return execFileSync('cargo', args, { cwd: crate, maxBuffer: 64 * 1024 * 1024, ...options });
    } catch (error) {
        console.error(
            error.code === 'ENOENT'
                ? 'Cargo was not found. The second opinion page needs Rust, see https://rustup.rs/.'
                : `Cargo failed. If the target is missing, run: rustup target add ${TARGET}`
        );
        process.exit(1);
    }
}

cargo(['build', '--release', '--locked', '--target', TARGET, '--manifest-path', manifest], {
    stdio: 'inherit',
    env: { ...process.env, CARGO_TARGET_DIR: join(crate, 'target'), CARGO_ENCODED_RUSTFLAGS: flags.join('\x1f') },
});

const wasm = readFileSync(join(crate, 'target', TARGET, 'release', 'second_opinion.wasm'));
const home = homedir();
for (const folder of [home, home.replaceAll('\\', '/')])
    if (wasm.includes(folder)) throw new Error(`The WebAssembly module names the folder ${folder}.`);

/** The crates that end up in the module: no build scripts, macros or tests. */
function bundledCrates() {
    const metadata = JSON.parse(
        cargo(['metadata', '--format-version', '1', '--locked', '--filter-platform', TARGET], { encoding: 'utf8' })
    );
    const packages = new Map(metadata.packages.map((each) => [each.id, each]));
    const nodes = new Map(metadata.resolve.nodes.map((each) => [each.id, each]));
    const found = new Set();
    const visit = (id) => {
        if (found.has(id) || packages.get(id).targets.some((target) => target.kind.includes('proc-macro'))) return;
        found.add(id);
        for (const { pkg, dep_kinds } of nodes.get(id).deps)
            if (dep_kinds.some(({ kind }) => kind === null)) visit(pkg);
    };
    visit(metadata.resolve.root);
    found.delete(metadata.resolve.root);
    return [...found].map((id) => packages.get(id)).sort((a, b) => a.name.localeCompare(b.name));
}

const BSD_3_CLAUSE = `Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this
list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice,
this list of conditions and the following disclaimer in the documentation
and/or other materials provided with the distribution.

3. Neither the name of the copyright holder nor the names of its contributors
may be used to endorse or promote products derived from this software without
specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR
ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS
OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN
IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.`;

/** The licence a crate is used under here: MIT where there is a choice. */
function licenseOf({ name, version, license, authors, repository, manifest_path }) {
    const choices = (license ?? '').split(/\s+OR\s+|\//);
    const chosen = ['MIT', 'BSD-3-Clause', 'Apache-2.0'].find((each) => choices.includes(each));
    if (!chosen) throw new Error(`${name} ${version} has the licence ${license}. Decide how to name it.`);
    const folder = dirname(manifest_path);
    const files = readdirSync(folder).filter((file) => /^licen[cs]e/i.test(file));
    const file =
        (chosen === 'MIT' && files.find((each) => /mit/i.test(each))) || files.find((each) => !/apache/i.test(each));
    const text = file ? readFileSync(join(folder, file), 'utf8').replaceAll('\r', '') : '';
    // Some copyright lines wrap, so take the whole paragraph.
    const paragraphs = text.split(/\n\s*\n/).map((each) => each.trim());
    const isCopyright = (each) => /^Copyright\b/i.test(each) && !each.includes('[');
    const copyright = chosen === 'Apache-2.0' ? [] : paragraphs.filter(isCopyright);
    if (license === 'Apache-2.0' && repository?.startsWith('https://github.com/Vanaheimr/'))
        copyright.push('Copyright 2026 GraphDefined GmbH');
    let terms = paragraphs
        .filter((each) => each && !isCopyright(each) && !/^(The )?MIT License/i.test(each))
        .join('\n\n');
    if (chosen === 'BSD-3-Clause' && !terms) terms = BSD_3_CLAUSE;
    if (chosen !== 'Apache-2.0' && !terms) throw new Error(`${name} ${version} comes without its licence text.`);
    if (!copyright.length)
        copyright.push(
            `Copyright ${authors.map((each) => each.replace(/\s*<.*>/, '')).join(', ') || `the ${name} authors`}`
        );
    return { title: `${name} ${version} — ${chosen}`, chosen, copyright, terms };
}

const lines = ['It also contains WebAssembly built from the following Rust crates:', ''];
const texts = new Map();
for (const each of bundledCrates()) {
    const { title, chosen, copyright, terms } = licenseOf(each);
    lines.push(title, ...copyright.flatMap((paragraph) => paragraph.split('\n').map((line) => `    ${line.trim()}`)));
    if (chosen === 'Apache-2.0') continue;
    const key = terms.replace(/\s+/g, ' ');
    const entry = texts.get(key) ?? { chosen, terms, names: [] };
    entry.names.push(each.name);
    texts.set(key, entry);
}
lines.push('Rust standard library — MIT', '    Copyright (c) The Rust Project Contributors');
for (const { chosen, terms, names } of texts.values())
    lines.push('', `${chosen}, for ${names.length > 12 ? 'most of the crates above' : names.join(', ')}:`, '', terms);

const output = join(crate, 'target', 'second-opinion');
mkdirSync(output, { recursive: true });
writeFileSync(join(output, 'second-opinion.wasm'), wasm);
writeFileSync(join(output, 'notices.txt'), lines.join('\n') + '\n');
console.log(`✓ second-opinion.wasm, ${Math.round(wasm.length / 1024)} KiB`);
