# Third-Party Notices

VPN Pilot is free software licensed under the GNU General Public License
v3.0 or later (see `LICENSE`). It incorporates the open-source
components listed below, each under its own license — all are
GPLv3-compatible (MIT / BSD-3-Clause / Apache-2.0). This file satisfies
their attribution requirements and must ship with any binary distribution.

Two categories are distinguished:

- **Linked libraries** — compiled into the vpn-pilot binary. All are
  permissive (MIT / BSD-3-Clause / Apache-2.0); none impose copyleft.
- **External programs** — launched as separate OS processes and not linked
  into vpn-pilot. Some may be included as separate executables in a release
  archive; their own licenses and required notices apply to those files.

This inventory covers the Windows amd64 watchdog binary. License and
copyright notices come from the corresponding Go modules.

---

## Linked libraries (compiled into the binary)

| Module | Version | License |
|--------|---------|---------|
| charm.land/bubbles/v2 | v2.1.0 | MIT |
| charm.land/bubbletea/v2 | v2.0.6 | MIT |
| charm.land/lipgloss/v2 | v2.0.3 | MIT |
| github.com/charmbracelet/x/ansi | v0.11.7 | MIT |
| github.com/charmbracelet/colorprofile | v0.4.3 | MIT |
| github.com/charmbracelet/ultraviolet | v0.0.0-20260416155717-489999b90468 | MIT |
| github.com/charmbracelet/x/term | v0.2.2 | MIT |
| github.com/charmbracelet/x/windows | v0.2.2 | MIT |
| github.com/clipperhouse/displaywidth | v0.11.0 | MIT |
| github.com/clipperhouse/uax29/v2 | v2.7.0 | MIT |
| github.com/lucasb-eyer/go-colorful | v1.4.0 | MIT |
| github.com/mattn/go-colorable | v0.1.13 | MIT |
| github.com/mattn/go-isatty | v0.0.20 | MIT |
| github.com/mattn/go-runewidth | v0.0.23 | MIT |
| github.com/muesli/cancelreader | v0.2.2 | MIT |
| github.com/rivo/uniseg | v0.4.7 | MIT |
| github.com/rs/zerolog | v1.33.0 | MIT |
| github.com/xo/terminfo | v0.0.0-20220910002029-abceb7e1c41e | MIT |
| gopkg.in/natefinch/lumberjack.v2 | v2.2.1 | MIT |
| github.com/atotto/clipboard | v0.1.4 | BSD-3-Clause |
| github.com/evanphx/json-patch/v5 | v5.9.11 | BSD-3-Clause |
| golang.org/x/sync | v0.20.0 | BSD-3-Clause |
| golang.org/x/sys | v0.44.0 | BSD-3-Clause |
| gopkg.in/yaml.v3 | v3.0.1 | MIT + Apache-2.0 (dual) |

The Go standard library is licensed under the same BSD-3-Clause terms as
`golang.org/x/sys` below (© The Go Authors).

---

## External programs (orchestrated, not linked)

vpn-pilot launches these as separate processes. In a source checkout, sing-box
is fetched from upstream by `scripts/fetch-singbox.ps1` or on the first
interactive start. A release archive may instead contain an unmodified
`bin/sing-box/sing-box.exe`; in that case the archive must also carry its
license and required notices. Other clients are installed by the user. Each
program remains governed by its own license.

vpn-pilot is an independent project and is not affiliated with SagerNet or the
sing-box project. The name sing-box appears only to identify the separately
distributed program that vpn-pilot runs. The sing-box license adds that no
derivative work may use its name or imply association with it without prior
consent.

| Program | License | Relationship |
|---------|---------|--------------|
| sing-box (SagerNet) | GPL-3.0-or-later, plus a clause on use of its name | Separate process; fetched from upstream for local use or included unmodified in a release archive with its license and notices. |
| Karing | GPLv3 | User-installed proxy client, run as external process. |
| v2rayN | GPLv3 | User-installed proxy client. |
| OpenVPN GUI / service | GPLv2 | User-installed tunnel client. |
| AmneziaWG | GPLv3 | User-installed tunnel client. |
| Cisco Secure Client / AnyConnect | Proprietary (Cisco EULA) | User-installed tunnel client. |
| nssm (optional service wrapper) | Public Domain | Not included. Install it from https://nssm.cc/ to run VPN Pilot as a Windows service. |

---

# Full license texts

## MIT License

The following modules are distributed under the MIT License. The permission
text is identical for all of them; only the copyright holders differ.

Copyright holders:

- charm.land/bubbles/v2 — Copyright (c) 2020-2026 Charmbracelet, Inc.
- charm.land/bubbletea/v2 — Copyright (c) 2020-2026 Charmbracelet, Inc.
- charm.land/lipgloss/v2 — Copyright (c) 2021-2026 Charmbracelet, Inc.
- github.com/charmbracelet/x/ansi — Copyright (c) 2023 Charmbracelet, Inc.
- github.com/charmbracelet/colorprofile — Copyright (c) 2020-2024 Charmbracelet, Inc.
- github.com/charmbracelet/ultraviolet — Copyright (c) 2025 Charmbracelet, Inc
- github.com/charmbracelet/x/term — Copyright (c) 2023 Charmbracelet, Inc.
- github.com/charmbracelet/x/windows — Copyright (c) 2023 Charmbracelet, Inc.
- github.com/clipperhouse/displaywidth — Copyright (c) 2025 Matt Sherman
- github.com/clipperhouse/uax29/v2 — Copyright (c) 2020 Matt Sherman
- github.com/lucasb-eyer/go-colorful — Copyright (c) 2013 Lucas Beyer
- github.com/mattn/go-colorable — Copyright (c) 2016 Yasuhiro Matsumoto
- github.com/mattn/go-isatty — Copyright (c) Yasuhiro MATSUMOTO <mattn.jp@gmail.com>
- github.com/mattn/go-runewidth — Copyright (c) 2016 Yasuhiro Matsumoto
- github.com/muesli/cancelreader — Copyright (c) 2022 Erik Geiser and Christian Muehlhaeuser
- github.com/rivo/uniseg — Copyright (c) 2019 Oliver Kuederle
- github.com/rs/zerolog — Copyright (c) 2017 Olivier Poitrey
- github.com/xo/terminfo — Copyright (c) 2016 Anmol Sethi
- gopkg.in/natefinch/lumberjack.v2 — Copyright (c) 2014 Nate Finch

```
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

---

## BSD-3-Clause — golang.org/x/sync, golang.org/x/sys

```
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

---

## BSD-3-Clause — github.com/atotto/clipboard

```
Copyright (c) 2013 Ato Araki. All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

   * Redistributions of source code must retain the above copyright
notice, this list of conditions and the following disclaimer.
   * Redistributions in binary form must reproduce the above
copyright notice, this list of conditions and the following disclaimer
in the documentation and/or other materials provided with the
distribution.
   * Neither the name of @atotto. nor the names of its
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

---

## BSD-3-Clause — github.com/evanphx/json-patch/v5

```
Copyright (c) 2014, Evan Phoenix
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

* Redistributions of source code must retain the above copyright notice, this
  list of conditions and the following disclaimer.
* Redistributions in binary form must reproduce the above copyright notice,
  this list of conditions and the following disclaimer in the documentation
  and/or other materials provided with the distribution.
* Neither the name of the Evan Phoenix nor the names of its contributors
  may be used to endorse or promote products derived from this software
  without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE
FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

---

## gopkg.in/yaml.v3 — MIT + Apache-2.0 (verbatim LICENSE)

```
This project is covered by two different licenses: MIT and Apache.

#### MIT License ####

The following files were ported to Go from C files of libyaml, and thus
are still covered by their original MIT license, with the additional
copyright staring in 2011 when the project was ported over:

    apic.go emitterc.go parserc.go readerc.go scannerc.go
    writerc.go yamlh.go yamlprivateh.go

Copyright (c) 2006-2010 Kirill Simonov
Copyright (c) 2006-2011 Kirill Simonov

Permission is hereby granted, free of charge, to any person obtaining a copy of
this software and associated documentation files (the "Software"), to deal in
the Software without restriction, including without limitation the rights to
use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies
of the Software, and to permit persons to whom the Software is furnished to do
so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

### Apache License ###

All the remaining project files are covered by the Apache license:

Copyright (c) 2011-2019 Canonical Ltd

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
```

NOTICE (gopkg.in/yaml.v3):

```
Copyright 2011-2016 Canonical Ltd.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
```

The full Apache License, Version 2.0 text is available at
http://www.apache.org/licenses/LICENSE-2.0 and applies to the
Apache-licensed portion of gopkg.in/yaml.v3 noted above.
