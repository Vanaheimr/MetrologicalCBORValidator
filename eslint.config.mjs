import js from '@eslint/js';
import globals from 'globals';

export default [
    { ignores: ['dist/**', 'test-results/**', 'playwright-report/**'] },
    js.configs.recommended,
    { files: ['tests/**/*.spec.mjs'], languageOptions: { globals: globals.browser } },
    {
        files: ['src/**/*.{js,mjs}'],
        languageOptions: {
            globals: {
                ...globals.browser,
                __APP_VERSION__: 'readonly',
                __MCBOR_VERSION__: 'readonly',
                __COSE_VERSION__: 'readonly',
            },
        },
    },
    { files: ['*.js', 'scripts/*.js'], languageOptions: { sourceType: 'commonjs', globals: globals.node } },
    { files: ['*.mjs', 'scripts/*.mjs', 'tests/**/*.mjs'], languageOptions: { globals: globals.nodeBuiltin } },
];
