import js from '@eslint/js';
import globals from 'globals';
import { stripTypeScriptTypes } from 'node:module';

export default [
    { ignores: ['dist/**', 'test-results/**', 'playwright-report/**', 'coverage/**', 'rust/**'] },
    js.configs.recommended,
    { files: ['tests/**/*.spec.mjs'], languageOptions: { globals: globals.browser } },
    {
        files: ['src/**/*.ts'],
        ignores: ['**/*.d.ts'],
        // Node's strip mode preserves source coordinates. ESLint checks the
        // executable code and both tsc projects check the types and imports.
        processor: {
            preprocess: (source) => [stripTypeScriptTypes(source, { mode: 'strip' })],
            postprocess: (messages) => messages.flat(),
        },
        languageOptions: {
            globals: {
                ...globals.browser,
                __APP_VERSION__: 'readonly',
                __MCBOR_VERSION__: 'readonly',
                __COSE_VERSION__: 'readonly',
                __RUST_MCBOR_VERSION__: 'readonly',
                __RUST_COSE_VERSION__: 'readonly',
            },
        },
    },
    { files: ['*.js', 'scripts/*.js'], languageOptions: { sourceType: 'commonjs', globals: globals.node } },
    { files: ['*.mjs', 'scripts/*.mjs', 'tests/**/*.mjs'], languageOptions: { globals: globals.nodeBuiltin } },
];
