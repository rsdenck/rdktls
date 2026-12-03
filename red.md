# [temporary-browser-blob-url-redacted]
# OpenCode Instructions: Documentation Standards and Branding

You are working on the `rdktls` repository:

`https://github.com/rsdenck/rdktls`

These instructions are mandatory and apply to all current and future documentation changes.

## 1. Absolute Markdown typography rule

NEVER, UNDER ANY CIRCUMSTANCES, use the Unicode em dash character `U+2014` in any Markdown document.

This is a strict and non-negotiable project requirement.

Applies to:
- README.md
- CONTRIBUTING.md
- CHANGELOG.md
- SECURITY.md
- LICENSE documentation, if applicable
- All files inside `docs/`
- All other `.md` and `.mdx` files
- Markdown code comments and examples when they are part of documentation

Use these alternatives instead:
- Periods to separate sentences.
- Commas to separate related ideas.
- Colons to introduce explanations.
- Parentheses for additional information.
- Standard hyphens `-` where grammatically appropriate.

Never replace the em dash with another typographic dash such as an en dash.

Before completing any documentation task:
1. Search all modified Markdown files for the character `U+2014`.
2. Remove every occurrence.
3. Search the entire repository for existing occurrences when performing documentation maintenance.
4. Verify that the final Markdown changes contain zero em dash characters.

Example validation command:

```bash
if grep -RIn --include='*.md' --include='*.mdx' $'\u2014' .; then
    echo "ERROR: Em dash character detected in Markdown documentation."
    exit 1
else
    echo "OK: No em dash characters found."
fi
```

Do not consider this rule optional. Never introduce the character when writing, editing, translating, formatting, or generating documentation.

## 2. Official rdktls logo

Use the logo provided by the project owner in the main `README.md`.

The logo is the official visual identity of rdktls and must be treated as a branding asset.

First, inspect the repository and identify whether the provided image already exists in the workspace or project assets.

Check locations such as:
- `assets/`
- `docs/assets/`
- `images/`
- `img/`
- Existing branding directories

If the actual image file is available:
1. Use the original image without redesigning it.
2. Preserve its aspect ratio.
3. Do not add text, backgrounds, borders, or unnecessary effects.
4. Prefer a transparent background.
5. Use the image near the top of `README.md`.
6. Make it visually appropriate for a horizontal GitHub README layout.
7. Use a relative repository path rather than a temporary external URL.

Recommended repository location:

`assets/rdktls-logo.png`

If the original logo is available in SVG format, prefer:

`assets/rdktls-logo.svg`

Important: The provided `[temporary-browser-blob-url]` address is a temporary browser resource. Do not insert it into the README, attempt to treat it as a permanent public URL, or invent a local file based on that address.

If the image itself is not available in the repository or workspace, do not create a substitute and do not claim that the original logo was integrated. Ask the project owner to provide the actual image file.

## 3. README branding

When the actual logo file is available, update the README header using the project's relative asset path.

Example:

```html
<p align="center">
  <img src="assets/rdktls-logo.png" alt="rdktls logo" width="520">
</p>
```

The README must maintain a clean, professional, technical presentation.

Do not introduce unnecessary slogans or marketing language.

## 4. Documentation consistency

All documentation must:
- Use clear and technically accurate language.
- Maintain consistent terminology for rdktls.
- Avoid invented capabilities, benchmarks, compatibility claims, and cryptographic support.
- Distinguish implemented functionality from planned functionality.
- Use consistent Markdown formatting.
- Use code blocks for terminal commands and configuration examples.
- Use relative links for internal documentation whenever possible.
- Avoid unnecessary emojis and decorative elements.
- Never use the em dash character.

## 5. Repository-wide enforcement

Inspect the existing Markdown documentation before making changes.

Identify:
- Existing em dash characters.
- Incorrect logo references.
- Broken relative links.
- Inconsistent project naming.
- Outdated descriptions.
- Incorrect claims about TLS, cryptographic engines, or post-quantum capabilities.

Correct these issues without changing application behavior unnecessarily.

If appropriate, add a documentation validation script or CI check that rejects the em dash character in `.md` and `.mdx` files.

The validation must fail when the forbidden character is detected.

## 6. Final verification

Before declaring the task complete, verify:

- [ ] No `.md` or `.mdx` document contains `U+2014`.
- [ ] The README uses the actual official rdktls logo when the asset is available.
- [ ] No temporary browser blob URL appears in documentation.
- [ ] Logo references use valid repository-relative paths.
- [ ] Markdown formatting is valid.
- [ ] Internal documentation links are valid.
- [ ] No unsupported technical claims were introduced.
- [ ] The documentation validation check passes.

These rules are permanent project documentation standards. Apply them to every future documentation task in this repository.
