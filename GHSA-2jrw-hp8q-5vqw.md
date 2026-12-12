# Upload validators can be bypassed with a made-up `Content-Type`, leading to stored XSS

> Official advisory: [GHSA-2jrw-hp8q-5vqw](https://github.com/django-cms/django-filer/security/advisories/GHSA-2jrw-hp8q-5vqw). Reported by Miguel Rafael Martín de Nicolás Acedo ([@miguel-hub1](https://github.com/miguel-hub1)). Fixed in django-filer 3.5.1.

## Summary

The AJAX upload endpoint trusted the multipart file's client-supplied `Content-Type` when selecting upload validators. An unrecognized MIME type could bypass the extension check and configured validators, while django-filer later derived the stored MIME type from the filename. An authenticated user with `filer.add_file` could upload HTML or unsanitized SVG that was served with a renderable content type, resulting in stored cross-site scripting when opened.

The official advisory also describes missing staff enforcement and CSRF protection on the endpoint, plus malformed MIME types that could trigger HTTP 500 responses. These issues were addressed in the 3.5.1 fix. See the official advisory for full impact, affected versions, mitigations, and patch details.

## Credit

Discovered and privately reported by Miguel Rafael Martín de Nicolás Acedo ([@miguel-hub1](https://github.com/miguel-hub1)).

## References

- [GitHub Security Advisory](https://github.com/django-cms/django-filer/security/advisories/GHSA-2jrw-hp8q-5vqw)
- [django-filer 3.5.1 release](https://github.com/django-cms/django-filer/releases/tag/3.5.1)
