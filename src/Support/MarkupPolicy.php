<?php

namespace SytxLabs\FileSanitizer\Support;

/**
 * URL and CSS checks shared by the HTML/SVG sanitizers. Values are normalized the way browsers
 * parse them first, so characters a browser ignores cannot hide a scheme or a CSS function.
 *
 * @internal
 */
final class MarkupPolicy
{
    private const DANGEROUS_CSS_PATTERN = '/(?:expression\s*\(|@import\b|url\s*\(|image-set\s*\(|behavior\s*:|-moz-binding\s*:)/i';

    /** Browsers drop tabs/newlines anywhere in a URL and trim leading control characters and spaces. */
    public static function normalizeUrl(string $url): string
    {
        return preg_replace('/[\x00-\x20\x7F]+/', '', $url) ?? '';
    }

    /** @param list<string> $allowedSchemes lowercase; URLs without a scheme are always accepted */
    public static function hasAllowedScheme(string $url, array $allowedSchemes): bool
    {
        if (preg_match('~^([^/?#\\\\:]*):~', self::normalizeUrl($url), $m) !== 1) {
            return true;
        }
        return in_array(strtolower($m[1]), $allowedSchemes, true);
    }

    /** Matches //host and the backslash spellings browsers treat the same way. */
    public static function isProtocolRelative(string $url): bool
    {
        return preg_match('~^[/\\\\]{2}~', self::normalizeUrl($url)) === 1;
    }

    /**
     * Matches javascript: in raw markup, also when characters are written as entities or the scheme
     * is split by tabs/newlines, e.g. java&#9;script: or java&#115;cript:.
     */
    public static function javascriptUrlPattern(): string
    {
        $entity = static fn (int ...$codes): string => sprintf(
            '&#0*(?:%s)(?![0-9]);?|&#x0*(?:%s)(?![0-9a-f]);?',
            implode('|', $codes),
            implode('|', array_map(dechex(...), $codes))
        );
        $ignored = '[\t\r\n]|&(?:Tab|NewLine);|' . $entity(9, 10, 13);
        $letters = array_map(static fn (string $c): string => '(?:' . $c . '|' . $entity(ord($c), ord(strtoupper($c))) . ')', str_split('javascript'));

        return '/' . implode('(?:' . $ignored . ')*+', $letters) . '(?:\s|' . $ignored . ')*+(?::|&colon;|' . $entity(58) . ')/i';
    }

    public static function hasDangerousCss(string $css): bool
    {
        return preg_match(self::DANGEROUS_CSS_PATTERN, $css) === 1 || preg_match(self::DANGEROUS_CSS_PATTERN, self::normalizeCss($css)) === 1;
    }

    /** True when a presentation attribute such as fill or filter references anything but a local #fragment. */
    public static function hasExternalCssReference(string $css): bool
    {
        return preg_match('/url\s*+\(\s*+["\']?+\s*+(?!#)|image-set\s*\(/i', self::normalizeCss($css)) === 1;
    }

    /** Resolves CSS escapes (\75 rl) and drops comments. */
    private static function normalizeCss(string $css): string
    {
        $css = preg_replace('~/\*.*?(?:\*/|$)~s', '', $css) ?? $css;
        $css = preg_replace_callback('/\\\\([0-9a-f]{1,6})(?:\r\n|[ \t\r\n\f])?/i', static function (array $m): string {
            $codePoint = (int) hexdec($m[1]);
            return $codePoint > 0 && $codePoint < 0x80 ? chr($codePoint) : '?';
        }, $css) ?? $css;
        return preg_replace('/\\\\(.)/s', '$1', $css) ?? $css;
    }
}
