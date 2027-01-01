'use strict';

const fs = require('fs');
const path = require('path');
const webpack = require('webpack');
const CopyPlugin = require('copy-webpack-plugin');
const TerserPlugin = require('terser-webpack-plugin');
const LicenseBanner = require('./scripts/license-banner-plugin');

const appVersion = require('./package.json').version;
const mcborVersion = require('@vanaheimr/metrological-cbor/package.json').version;
const coseVersion = require('@vanaheimr/cose/package.json').version;

// Written by scripts/build-rust.mjs.
const rust = path.resolve(__dirname, 'rust/second-opinion');
const rustBuild = path.join(rust, 'target/second-opinion');
const cargoLock = fs.readFileSync(path.join(rust, 'Cargo.lock'), 'utf8');

/** A Rust library with the commit it was built from, e.g. `v0.1.0 (1b6d119)`. */
function crateVersion(name) {
    const entry = new RegExp(`name = "${name}"\\s+version = "([^"]+)"\\s+source = "git[^"#]+#([0-9a-f]{7})`);
    const [, version, commit] = entry.exec(cargoLock) ?? [];
    if (!version) throw new Error(`Cargo.lock does not pin ${name} to a commit.`);
    return `v${version} (${commit})`;
}

module.exports = {
    mode: 'production',
    entry: { validator: './src/index.ts', 'second-opinion': './src/second-opinion.ts' },
    experiments: { typescript: true },
    target: ['web', 'es2022'],
    resolve: { alias: { 'second-opinion.wasm$': path.join(rustBuild, 'second-opinion.wasm') } },
    // Inside the script, so that the page needs no connection to load it.
    module: { rules: [{ test: /\.wasm$/, type: 'asset/bytes' }] },
    devtool: false,

    output: {
        path: path.resolve(__dirname, 'dist'),
        filename: '[name].js',
        clean: true,
    },

    plugins: [
        new webpack.DefinePlugin({
            __APP_VERSION__: JSON.stringify(appVersion),
            __MCBOR_VERSION__: JSON.stringify(mcborVersion),
            __COSE_VERSION__: JSON.stringify(coseVersion),
            __RUST_MCBOR_VERSION__: JSON.stringify(crateVersion('metrological-cbor')),
            __RUST_COSE_VERSION__: JSON.stringify(crateVersion('vanaheimr-cose')),
        }),
        new LicenseBanner({
            title: `Metrological CBOR Validator ${appVersion}`,
            copyright: 'Copyright 2027 GraphDefined GmbH',
            license: 'Apache License 2.0',
            url: 'https://github.com/Vanaheimr/MetrologicalCBORValidator',
            notices: { 'second-opinion.js': path.join(rustBuild, 'notices.txt') },
        }),
        new CopyPlugin({
            patterns: [
                { from: 'src/index.html', to: 'index.html' },
                { from: 'src/second-opinion.html', to: 'second-opinion.html' },
                { from: 'src/styles.css', to: 'styles.css' },
            ],
        }),
    ],

    optimization: {
        minimizer: [
            new TerserPlugin({
                // Keep the /*! … */ license banners of the bundled libraries
                // inside the scripts instead of emitting further files.
                extractComments: false,
                terserOptions: { format: { comments: /^\**!/ } },
            }),
        ],
    },

    performance: {
        // The bundle carries the COSE algorithm registry and the @noble
        // cryptography underneath it; the size is intentional.
        hints: false,
    },
};
