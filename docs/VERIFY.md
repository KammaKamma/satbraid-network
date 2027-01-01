# Verify a download

`install.sh` and `install.ps1` already compare the SHA-256. Do it yourself like this.

**1. Hash.** Download the archive and `SHA256SUMS` from the same release, then:

```bash
sha256sum --check --ignore-missing SHA256SUMS      # Linux
shasum -a 256 --check --ignore-missing SHA256SUMS  # macOS
```

```powershell
Get-FileHash .\satbraid-x86_64-pc-windows-msvc.zip  # compare with the line in SHA256SUMS
```

**2. Origin.** The hash shows that the file is complete, not who built it. The build attestation shows
that GitHub Actions built this exact file from this repository:

```bash
gh attestation verify satbraid-x86_64-unknown-linux-musl.tar.gz --repo KammaKamma/satbraid-network
```

**3. Virus scan.** Release notes link the VirusTotal page of each file. You can also open
`https://www.virustotal.com/gui/file/<SHA-256>` yourself. New unsigned programs sometimes trigger one
or two generic detections. A clean result is no proof of safety either.

**4. Build it yourself.** This is the script the release uses:

```bash
git clone https://github.com/KammaKamma/satbraid-network && cd satbraid-network
git checkout v0.2.0
scripts/package.sh x86_64-unknown-linux-musl
```

Builds are not yet bit-for-bit reproducible, so your hash will differ.

Keep that build to yourself. Cargo mixes the folder you built in into hashes inside the program, and no
script can find those. The files on the release page are built on GitHub's machines, and
`scripts/check_private.py` refuses a build that contains the home directory, user name, computer name or
git e-mail of the machine, as text or as a hash.
