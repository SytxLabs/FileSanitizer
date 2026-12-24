<?php

namespace SytxLabs\FileSanitizer\Tests\Support;

use PHPUnit\Framework\TestCase;
use SytxLabs\FileSanitizer\Support\MarkupPolicy;

final class MarkupPolicyTest extends TestCase
{
    /** @return array<string, array{0: string, 1: bool}> */
    public static function schemeProvider(): array
    {
        return [
            'no scheme' => ['images/a.png', true],
            'colon in path' => ['a/b:c', true],
            'colon in query' => ['?a=b:c', true],
            'allowed, mixed case' => ['MailTo:a@b.test', true],
            'tab inside' => ["java\tscript:x", false],
            'newline inside' => ["java\r\nscript:x", false],
            'leading control character' => ["\x01javascript:x", false],
            'tab before colon' => ["javascript\t:x", false],
            'unknown scheme' => ['blob:x', false],
        ];
    }

    /** @dataProvider schemeProvider */
    public function testSchemeAllowlist(string $url, bool $expected): void
    {
        self::assertSame($expected, MarkupPolicy::hasAllowedScheme($url, ['mailto']));
    }

    public function testProtocolRelativeUrls(): void
    {
        foreach (['//h/p', '/\\h/p', '\\\\h/p', "/\t/h/p", ' //h'] as $url) {
            self::assertTrue(MarkupPolicy::isProtocolRelative($url), $url);
        }
        self::assertFalse(MarkupPolicy::isProtocolRelative('/h//p'));
    }

    public function testCssChecksResolveEscapesAndComments(): void
    {
        foreach (['url(x)', 'u\\72l(x)', '\\75 rl(x)', 'u\\rl(x)', 'ur/**/l(x)', 'image-set("x" 1x)'] as $css) {
            self::assertTrue(MarkupPolicy::hasDangerousCss($css), $css);
        }
        self::assertFalse(MarkupPolicy::hasDangerousCss('color:red'));
        foreach (['url(#a)', "url( '#a' ) none", 'red'] as $css) {
            self::assertFalse(MarkupPolicy::hasExternalCssReference($css), $css);
        }
        foreach (['url(//h)', 'url( "http://h")', 'url(#a) url(x.svg#b)', 'u\\72l(//h)'] as $css) {
            self::assertTrue(MarkupPolicy::hasExternalCssReference($css), $css);
        }
    }

    public function testJavascriptUrlPattern(): void
    {
        $everyLetterEncoded = implode('', array_map(static fn (string $c): string => '&#' . ord($c) . ';', str_split('javascript:')));
        foreach (['javascript:', 'JavaScript :', 'java&#9;script:', 'java&#x0A;script:', 'java&Tab;script:', "java\nscript:", 'java&#115;cript:', 'j&#x61;vascript&colon;', $everyLetterEncoded] as $text) {
            self::assertSame(1, preg_match(MarkupPolicy::javascriptUrlPattern(), $text), $text);
        }
        foreach (['java script:', 'javascript is a language', 'java&#90;script:'] as $text) {
            self::assertSame(0, preg_match(MarkupPolicy::javascriptUrlPattern(), $text), $text);
        }
    }
}
