# Temporary COSE package

The npm release 0.20.0 accepts three non-DER keyUsage bit strings.
This private tarball contains the code at
[COSE.TS 53d8c9d](https://github.com/Vanaheimr/COSE.TS/commit/53d8c9d6294fcb4d8eb0c008095d72de61666097).
The validator lockfile records its SHA-512 integrity. Its version identifies
a local build. It must not be published.

To inspect the build, check that the source tree under src/ matches that
commit. Run npm ci and npm run build in the COSE.TS checkout with the
TypeScript 7.1.2 toolchain. Copy dist/, LICENSE, NOTICE, README.md,
CHANGELOG.md and package.json to an empty staging directory. In that copy
set version to 0.20.1-git.53d8c9d, gitHead to the full commit above and
private to true. Remove scripts, devDependencies and publishConfig.
Run npm pack --ignore-scripts there and compare the extracted JavaScript
and declarations. The build used the changelog before the toolchain note.

Once a registry package includes both X.690 fixes, replace the file
dependency with that version, regenerate package-lock.json and remove
this directory. Run npm ci, npm run verify and the worker and Wasm
certificate checks in MCBORConformanceTests before releasing.
