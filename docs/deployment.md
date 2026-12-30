# Hosting the validator

The validator is five static files. It needs a web server that sends the right
headers, and nothing else: no database, no server-side code, no connection to
other hosts.

## What you need

- The five files `index.html`, `styles.css`, `validator.js`,
  `second-opinion.html` and `second-opinion.js`, all from the same version.
  Take them from the archive of a [release](https://github.com/Vanaheimr/MetrologicalCBORValidator/releases),
  or [build them yourself](../README.md#building).
- **HTTPS.** Without it, anybody between the server and the reader can change
  the page, and with it every verdict. Browsers also refuse the copy buttons on
  plain HTTP.
- **A host name of its own**, such as `validator.example.org`. The files work in
  a subdirectory too, but other pages of the same host could then reach into the
  validator.
- A host that lets you set HTTP headers. GitHub Pages does not. The page works
  there, but its worker runs without the policy below.

## GitHub Pages

Before the first deployment, open [Settings → Pages](https://github.com/Vanaheimr/MetrologicalCBORValidator/settings/pages)
and select **GitHub Actions** under **Build and deployment → Source**.
The [Pages workflow](../.github/workflows/pages.yml) runs on pushes to
`master` or `main`. To redeploy, choose **Actions → Deploy GitHub Pages →
Run workflow** and select either branch.

The build uses Node.js 24 and Rust with the `wasm32-unknown-unknown` target.
It checks the distribution and runs the unit tests before uploading only
`dist/`. The deployment job publishes that artifact to the `github-pages`
environment. Its URL appears in the workflow summary. With the default domain,
open `https://vanaheimr.github.io/MetrologicalCBORValidator/` and follow
the second opinion link to check both pages.

GitHub Pages is suitable for a public demo. The HTML policy still applies
to each page, but Pages cannot set the worker or framing headers below.
For sensitive documents, use a dedicated origin with the recommended headers.

## The headers

| Header | Files | Purpose |
| --- | --- | --- |
| `Content-Security-Policy` | all, with a policy of its own for `second-opinion.*` | The browser refuses every connection to other hosts. The policy inside the pages does not cover their workers and cannot forbid framing |
| `X-Content-Type-Options: nosniff` | all | The browser relies on the stated type |
| `Cache-Control: no-cache` | all | The browser asks for changes each time, so that files of two versions never meet |

`.js` files have to be sent as `text/javascript` or `application/javascript`, `.css` as `text/css` and
`.html` as `text/html`. The servers below do that by default. Compression pays
off: `second-opinion.js` shrinks from 1.5 MB to about 600 KB.

The examples serve `/var/www/validator` over HTTP. Replace the host name and add
your certificate. Caddy obtains one by itself.

### nginx

```nginx
map $uri $validator_policy {
    default                        "default-src 'none'; script-src 'self'; worker-src 'self'; style-src 'self'; img-src data:; connect-src 'none'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'";
    ~/second-opinion\.(html|js)$   "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; style-src 'self'; img-src data:; connect-src 'none'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'";
}

server {
    listen 80;
    server_name validator.example.org;
    root /var/www/validator;
    index index.html;
    charset utf-8;

    add_header Content-Security-Policy $validator_policy always;
    add_header X-Content-Type-Options nosniff always;
    add_header Cache-Control no-cache always;

    gzip on;
    gzip_types text/css text/javascript application/javascript;
}
```

`map` belongs outside `server`, in the `http` context. Files in
`/etc/nginx/conf.d` are read there. A `location` with an `add_header` of its own
drops the three above, so repeat them in it.

### Apache

`mod_headers` has to be active, and `mod_deflate` with `mod_filter` for the
compression.

```apache
<VirtualHost *:80>
    ServerName validator.example.org
    DocumentRoot "/var/www/validator"
    AddDefaultCharset utf-8

    <Directory "/var/www/validator">
        Require all granted
        DirectoryIndex index.html

        Header always set Content-Security-Policy "default-src 'none'; script-src 'self'; worker-src 'self'; style-src 'self'; img-src data:; connect-src 'none'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'"
        Header always set X-Content-Type-Options "nosniff"
        Header always set Cache-Control "no-cache"

        <FilesMatch "^second-opinion\.(html|js)$">
            Header always set Content-Security-Policy "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; style-src 'self'; img-src data:; connect-src 'none'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'"
        </FilesMatch>

        <IfModule mod_filter.c>
            AddOutputFilterByType DEFLATE text/html text/css text/javascript application/javascript
        </IfModule>
    </Directory>
</VirtualHost>
```

### Caddy

```caddyfile
validator.example.org {
	root * /var/www/validator
	encode

	@opinion path */second-opinion.html */second-opinion.js
	@validator not path */second-opinion.html */second-opinion.js

	header @validator Content-Security-Policy "default-src 'none'; script-src 'self'; worker-src 'self'; style-src 'self'; img-src data:; connect-src 'none'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'"
	header @opinion Content-Security-Policy "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; style-src 'self'; img-src data:; connect-src 'none'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'"
	header X-Content-Type-Options nosniff
	header Cache-Control no-cache

	file_server
}
```

## Checking the result

```sh
node scripts/check-host.mjs https://validator.example.org/
```

compares types, headers and policies with what the files demand, and the files
themselves with those in `dist/`. Leave `dist/` out by adding `--headers-only`
if you did not build the same version. The script needs Node.js and this
repository, but no `npm ci`.

Then open the page, choose the example **Signed transaction** and press
**Get a second opinion**. The status line of the second page has to be green and
say that both programs agree.

## Updating

Replace all five files together. Pages that are already open keep their version
until they are loaded again. The version is stated in the footer and in every
exported report. [SECURITY.md](../SECURITY.md) says which versions receive
fixes. Watch the releases of the repository to learn about them.

## Privacy

Documents, keys and results never reach the server. Its access log records who
opened the page and when, like that of any other page. The only thing the page
stores in the browser is the chosen language.
