# Upload validators can be bypassed with a made-up `Content-Type`, leading to stored XSS

## Summary

`filer.utils.files.handle_request_files_upload()` passes the **client-supplied**
`Content-Type` of the multipart part to `filer.validation.validate_upload()`, while
`filer.models.filemodels.File.file_data_changed()` later **re-derives and stores** the
MIME type from the *file name*. The two can disagree.

Because `mimetypes.guess_all_extensions()` returns an empty list for any MIME type it
does not know, the extension/MIME consistency check in `handle_request_files_upload()`
is skipped for a made-up type. Declaring a type such as `image/x-not-a-real-type` for a
file named `evil.html` therefore runs **no validator at all** — neither the `deny_html`
nor the `sanitize_svg` entry of the default `FILE_VALIDATORS` matches that type.

The file is then stored with `mime_type` `text/html` (or `image/svg+xml`) and served as
such. With the default `FILER_IS_PUBLIC_DEFAULT = True` it lands in public media and is
served by the web server as HTML, giving **stored XSS on the site's own origin**.

Setting `FILER_MIME_TYPE_WHITELIST = ["image/*"]` — the mitigation the documentation
recommends over the block list — does **not** help: the made-up type matches the
wildcard.

## Affected component

- `filer/utils/files.py`, `handle_request_files_upload()`
- Reached from `filer/admin/clipboardadmin.py`, `ajax_upload()`
  (`admin/filer/clipboard/operations/upload/…`)

The admin change view is **not** affected: `FileAdminChangeFrom.clean()` already derives
the MIME type from the file name.

## Affected versions

Reproduced on `master` at 29cd5378 (3.5). The validation framework was introduced in
3.0, and `handle_request_files_upload()` has trusted `upload.content_type` since then.

## Impact

An authenticated user holding `filer.add_file` can store an arbitrary HTML or an
unsanitized SVG document in media and have it served with a renderable content type.
Any visitor opening the file executes attacker JavaScript in the site's origin —
session cookies, admin CSRF tokens, and any same-origin data are exposed.

`ajax_upload()` is additionally decorated `@csrf_exempt` and is not wrapped in
`admin_site.admin_view()`, so an attacker-controlled page can drive the upload through
the browser of a logged-in victim who holds the permission. This lowers the bar from
"malicious editor" to "external attacker with a victim to phish", and is the reason the
two issues are reported together.

Suggested severity: CVSS 3.1 `AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N` (6.4, Medium) —
adjust to taste; the scope change reflects the XSS crossing into visitors' browsers.

## Steps to reproduce

Any django-filer install with the default settings. Log in as a user with
`filer.add_file`, keep the session cookie, then send two otherwise identical uploads
that differ **only** in the declared part `type=`:

```bash
printf '<html><body><script>alert(document.domain)</script></body></html>' > evil.html

# 1. Honest content type -- correctly rejected
curl -s -b cookies.txt -X POST \
  "$TARGET/admin/filer/clipboard/operations/upload/no_folder/" \
  -F "file=@evil.html;type=text/html"
# {"error": "['File \"evil.html\": HTML upload denied by site security policy']"}

# 2. Made-up content type -- accepted
curl -s -b cookies.txt -X POST \
  "$TARGET/admin/filer/clipboard/operations/upload/no_folder/" \
  -F "file=@evil.html;type=image/x-not-a-real-type"
# {"thumbnail": null, "alt_text": "", "label": "evil.html", "file_id": 1}
```

Note that no CSRF token is sent in either request.

Fetching the resulting URL returns `Content-Type: text/html` with the `<script>` intact,
and the script executes in the site's origin (verified in a browser: `document.title`
rewritten by the payload, `location.origin` equal to the application's).

The same works for SVG with `-F "file=@evil.svg;type=image/x-not-a-real-type"`, which
bypasses `sanitize_svg`.

With `FILER_MIME_TYPE_WHITELIST = ["image/*"]`, step 2 still succeeds.

## Suggested fix

Validate against the MIME type derived from the file name — the one that ends up on the
model and that decides how the file is served — and keep the declared content type only
for the consistency check:

```python
def handle_request_files_upload(request):
    is_raw = False
    upload = list(request.FILES.values())[0]
    filename = upload.name
    _, iext = os.path.splitext(filename)
    declared_mime_type = upload.content_type.lower()
    extensions = mimetypes.guess_all_extensions(declared_mime_type)
    if declared_mime_type != 'application/octet-stream' and extensions and iext.lower() not in extensions:
        msg = "MIME-Type '{mimetype}' does not correspond to file extension of {filename}."
        raise UploadException(msg.format(mimetype=declared_mime_type, filename=filename))
    mime_type = mimetypes.guess_type(filename)[0] or 'application/octet-stream'
    return upload, filename, is_raw, mime_type
```

This matches what `FileAdminChangeFrom.clean()` already does. It is slightly stricter
than before: an upload whose extension `mimetypes` cannot resolve now validates as
`application/octet-stream` and is rejected by the default validator.

For the CSRF part: drop `@csrf_exempt`, wrap the view in `admin_site.admin_view()`, and
add `headers: {'X-CSRFToken': …}` to the Dropzone configuration in
`filer/static/filer/js/addons/dropzone.init.js` (it currently sends no token, so the
decorator cannot simply be removed without the JS change).

## Precedent in this project

This report follows the same shape as CVE-2026-69131 / GHSA-vf85-8ff2-3r9w
(`delete_files_or_folders` omitting the per-folder edit-permission check), which this
project accepted, fixed in 3.5.0 and published with a CVE at CVSS 4.3
(`AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N`).

Two differences argue for at least the same treatment here:

- that issue only manifests when the optional per-folder permission system is switched
  on (`FILER_ENABLE_PERMISSIONS`, off by default); this one applies to a stock install;
- that issue is scored `S:U / C:N`; stored XSS crosses into visitors' browsers and
  exposes session material, which is `S:C / C:L`.

## Related low-severity finding

`BaseImage.matches_file_type()` unpacked `mime_type.split('/')` into two names and
`File.mime_subtype` indexed `[1]`; a `Content-Type: bogus` (no slash) on an upload was
enough to raise `ValueError` and return an unhandled 500. `str.partition()` fixes it.

## Credit

Reported by <tu nombre / handle>.

## Disclosure

Reported privately; happy to hold publication until a fix is released. Patches and
regression tests for all of the above are available on request.
