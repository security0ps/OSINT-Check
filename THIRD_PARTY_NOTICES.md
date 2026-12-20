# Third-party notices

The [OSINT-Check Community License](LICENSE) applies to original project materials. The components below retain their own licenses. Keep the notices and license texts with redistributed copies, including documentation accompanying binaries.

## Code included in this repository

| Component | Origin and use | License and notices |
|---|---|---|
| Go networking packages | [golang.org/x/net v0.63.0](https://pkg.go.dev/golang.org/x/net@v0.63.0) provides HTML parsing, IDNA processing and public suffix lookup. See the [vendored package list](vendor/modules.txt). | [BSD 3-Clause](vendor/golang.org/x/net/LICENSE) and [patent grant](vendor/golang.org/x/net/PATENTS) |
| Go text packages | [golang.org/x/text v0.44.0](https://pkg.go.dev/golang.org/x/text@v0.44.0) provides Unicode normalization, bidirectional text handling and transformations for IDNA. | [BSD 3-Clause](vendor/golang.org/x/text/LICENSE) and [patent grant](vendor/golang.org/x/text/PATENTS) |
| go-msgauth | [Upstream v0.7.1](https://github.com/emersion/go-msgauth/tree/07d6c45de657b6611d9c77c07192987a2b4c008d) provides DKIM and DMARC code. The [local copy](internal/thirdparty/msgauth/README.md) includes modifications. | [MIT](internal/thirdparty/msgauth/LICENSE) |

## Public Suffix List

The vendored Go public suffix package contains generated data based on the [Public Suffix List](https://publicsuffix.org/). Its [version declaration](vendor/golang.org/x/net/publicsuffix/table.go) identifies [the source data at revision d6c92f1](https://github.com/publicsuffix/list/blob/d6c92f1bbb7433e5db7b8405c25d4035fb8ff376/public_suffix_list.dat). The list is available under the [Mozilla Public License 2.0](https://www.mozilla.org/MPL/2.0/).

## Builds and deployments

The [Dockerfile](Dockerfile) builds the application with [Go](https://go.dev/LICENSE) and uses [Alpine Linux](https://alpinelinux.org/) for the runtime image. The [Compose deployment](deploy/docker-compose.yml) uses [Caddy](https://github.com/caddyserver/caddy/blob/master/LICENSE). These components and the packages in their images have separate terms. When redistributing a binary or image, include the notices and any required source materials for the actual versions you ship.

## External intelligence providers

Access to data, API quotas and redistribution of results are governed by each provider's terms. Permission to perform paid analysis under the project license does not grant permission to use a provider's free tier for that work. Review the [provider overview](README.md#licenses-of-the-free-plans) and the provider's current terms before use.

## Included license texts

### golang.org/x/net and golang.org/x/text

```text
Copyright 2009 The Go Authors.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

   * Redistributions of source code must retain the above copyright
notice, this list of conditions and the following disclaimer.
   * Redistributions in binary form must reproduce the above
copyright notice, this list of conditions and the following disclaimer
in the documentation and/or other materials provided with the
distribution.
   * Neither the name of Google LLC nor the names of its
contributors may be used to endorse or promote products derived from
this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
"AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

### go-msgauth

```text
MIT License

Copyright (c) 2017 emersion

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```
