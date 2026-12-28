// Injected by webpack.DefinePlugin.
declare const __APP_VERSION__: string;
declare const __MCBOR_VERSION__: string;
declare const __COSE_VERSION__: string;
declare const __RUST_MCBOR_VERSION__: string;
declare const __RUST_COSE_VERSION__: string;

// Built by scripts/build-rust.mjs and put into second-opinion.js by webpack.
declare module 'second-opinion.wasm' {
    const bytes: Uint8Array<ArrayBuffer>;
    export default bytes;
}
