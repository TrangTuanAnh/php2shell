# Windows Best-Fit Character Mapping

## What Is Best-Fit Mapping?

When Windows converts Unicode (UTF-16) text to a legacy ANSI code page via `WideCharToMultiByte()`, characters that don't exist in the target code page are replaced with their "best fit" — the closest visual equivalent in the target character set.

This is a **lossy conversion** designed for display compatibility, not security. The Windows C runtime performs this mapping transparently, without any notification to the application.

## The API

```c
int WideCharToMultiByte(
    UINT   CodePage,        // Target code page (e.g., 1252, 932)
    DWORD  dwFlags,         // 0 = enable Best-Fit mapping
    LPCWCH lpWideCharStr,   // Input UTF-16 string
    int    cchWideChar,     // Input length
    LPSTR  lpMultiByteStr,  // Output buffer
    int    cbMultiByte,     // Output buffer size
    LPCCH  lpDefaultChar,   // Fallback char (if no mapping)
    LPBOOL lpUsedDefaultChar // Set to TRUE if fallback was used
);
```

The flag `WC_NO_BEST_FIT_CHARS` disables this behavior, but PHP-CGI does **not** set this flag.

## Characters That Map to Hyphen-Minus (0x2D)

### Code Page 1252 (Western European)

| Unicode | Byte | Name | Maps To |
|---------|------|------|---------|
| U+00AD | 0xAD | SOFT HYPHEN | 0x2D (-) |

### Code Page 932 (Japanese / Shift-JIS)

| Unicode | Name | Maps To |
|---------|------|---------|
| U+00AD | SOFT HYPHEN | 0x2D (-) |
| U+2013 | EN DASH | 0x2D (-) |
| U+FF0D | FULLWIDTH HYPHEN-MINUS | 0x2D (-) |

### Code Page 936 (Chinese Simplified / GBK)

| Unicode | Name | Maps To |
|---------|------|---------|
| U+00AD | SOFT HYPHEN | 0x2D (-) |
| U+2010 | HYPHEN | 0x2D (-) |
| U+2011 | NON-BREAKING HYPHEN | 0x2D (-) |
| U+2012 | FIGURE DASH | 0x2D (-) |
| U+FF0D | FULLWIDTH HYPHEN-MINUS | 0x2D (-) |

### Code Page 950 (Chinese Traditional / Big5)

| Unicode | Name | Maps To |
|---------|------|---------|
| U+00AD | SOFT HYPHEN | 0x2D (-) |
| U+2010 | HYPHEN | 0x2D (-) |
| U+2011 | NON-BREAKING HYPHEN | 0x2D (-) |
| U+FE58 | SMALL EM DASH | 0x2D (-) |
| U+FF0D | FULLWIDTH HYPHEN-MINUS | 0x2D (-) |

## Security Implications

Best-Fit mapping creates a class of vulnerabilities where input validation and input processing happen in different character encoding contexts:

1. **Validation** occurs on the Unicode/URL-decoded representation
2. **Processing** occurs after Best-Fit conversion to ANSI

Any security check that operates on pre-conversion data can be bypassed if the check doesn't account for all possible Best-Fit equivalents.

## References

- [Unicode Consortium: Best Fit Mapping](https://www.unicode.org/Public/MAPPINGS/VENDORS/MICSFT/WindowsBestFit/)
- [Microsoft: WideCharToMultiByte](https://learn.microsoft.com/en-us/windows/win32/api/stringapiset/nf-stringapiset-widechartomultibyte)
- [BitSight: Windows Encoding Gone Wrong](https://www.bitsight.com/blog/cve-2024-4577-windows-encoding-gone-wrong)
