<?php

namespace SytxLabs\FileSanitizer\Sanitizer;

use SytxLabs\FileSanitizer\Contracts\OutputInterface;
use SytxLabs\FileSanitizer\Contracts\SanitizerInterface;
use SytxLabs\FileSanitizer\Contracts\StreamInterface;
use SytxLabs\FileSanitizer\Dto\Issue;
use SytxLabs\FileSanitizer\Dto\SanitizeReport;
use SytxLabs\FileSanitizer\Enums\IssueSeverity;
use SytxLabs\FileSanitizer\Stream\FileChunker;
use SytxLabs\FileSanitizer\Stream\FileWriter;
use SytxLabs\FileSanitizer\Support\MarkupPolicy;

final class SvgSanitizer implements SanitizerInterface
{
    private const DISALLOWED_ELEMENTS = [
        'script', 'foreignobject', 'iframe', 'object', 'embed', 'audio', 'video',
        'animate', 'animatemotion', 'animatetransform', 'set', 'discard',
        'metadata', 'desc', 'title', 'style', 'link', 'image', 'use', 'feimage',
        // XHTML elements that load, submit or redirect when embedded in an SVG
        'meta', 'base', 'form', 'input', 'button', 'img', 'picture', 'source', 'frame',
    ];

    /** Compared by local name, because any prefix can be bound to the XLink namespace. */
    private const URL_ATTRIBUTES = ['href', 'src', 'action', 'formaction'];
    private const ALLOWED_URL_SCHEMES = ['mailto', 'tel'];
    private const CSS_REFERENCE_ATTRIBUTES = [
        'fill', 'stroke', 'filter', 'mask', 'mask-image', 'clip-path', 'cursor',
        'marker', 'marker-start', 'marker-mid', 'marker-end',
    ];
    private const XML_NAME_PATTERN = '/^[A-Za-z_:\x80-\xFF][A-Za-z0-9_:.\-\x80-\xFF]*$/D';
    private const NAME_STOP_CHARS = [' ', "\t", "\n", "\r", '/', '>'];
    private const WHITESPACE_CHARS = [' ', "\t", "\n", "\r"];

    /** @param array<string, mixed>|null $options */
    public function __construct(private readonly ?StreamInterface $stream = null, private readonly ?OutputInterface $output = null, private readonly ?array $options = null)
    {
    }

    public function supports(string $mimeType, string $path): bool
    {
        return $mimeType === 'image/svg+xml' || str_ends_with(strtolower($path), '.svg');
    }

    public function sanitize(string $inputPath, string $outputPath, bool $sanitizeAlways = false): SanitizeReport
    {
        $options = $this->options ?? [];
        $stream = $this->stream ?? new FileChunker($inputPath);
        $writer = $this->output ?? new FileWriter($outputPath);

        $bufferSize = $options['bufferSize'] ?? 1048576;
        $maxCarry = $options['maxCarry'] ?? 4194304;

        $stream->rewind();
        $removed = $this->streamSanitize($stream, $writer, $bufferSize, $maxCarry);

        return new SanitizeReport($outputPath, $removed > 0, [new Issue('svg_cleaned', sprintf('SVG cleaned with strict policy rules; %d risky or metadata nodes/attributes removed.', $removed), IssueSeverity::Info)]);
    }

    private function streamSanitize(StreamInterface $stream, OutputInterface $writer, int $bufferSize, int $maxCarry): int
    {
        $carry = '';
        $removed = 0;
        $stack = [];
        $skipDepth = 0;
        $eof = false;
        $textAccum = '';

        while (!$eof) {
            $chunk = $stream->read($bufferSize);
            if ($chunk === false || $chunk === '') {
                $eof = true;
                $chunk = '';
            }
            if (strlen($carry) > $maxCarry) {
                if ($skipDepth === 0 && $stack !== []) {
                    $writer->write($this->xmlEncode($carry));
                }
                $carry = '';
                $stack = [];
                $skipDepth = 0;
            }
            if (strlen($textAccum) > $maxCarry) {
                $holdBack = min(strlen($textAccum), 40);
                if ($skipDepth === 0 && $stack !== []) {
                    $writer->write($this->xmlEncode($this->decodeValue(substr($textAccum, 0, strlen($textAccum) - $holdBack))));
                }
                $textAccum = substr($textAccum, strlen($textAccum) - $holdBack);
            }

            $buffer = $carry . $chunk;
            $carry = '';
            $len = strlen($buffer);
            $pos = 0;

            while (true) {
                if ($pos >= $len) {
                    if ($eof) {
                        $this->flushText($textAccum, $stack, $skipDepth, $writer);
                    }
                    break;
                }

                if ($buffer[$pos] !== '<') {
                    $ltPos = strpos($buffer, '<', $pos);
                    if ($ltPos === false) {
                        if ($eof) {
                            $textAccum .= substr($buffer, $pos);
                            $this->flushText($textAccum, $stack, $skipDepth, $writer);
                            break;
                        }
                        $safeEnd = max($pos, $len - 3);
                        if ($safeEnd > $pos) {
                            $textAccum .= substr($buffer, $pos, $safeEnd - $pos);
                        }
                        $carry = substr($buffer, $safeEnd);
                        break;
                    }
                    if ($ltPos > $pos) {
                        $textAccum .= substr($buffer, $pos, $ltPos - $pos);
                    }
                    $pos = $ltPos;
                }
                if ($pos + 1 >= $len) {
                    if ($eof) {
                        $textAccum .= '<';
                        $this->flushText($textAccum, $stack, $skipDepth, $writer);
                        break;
                    }
                    $carry = substr($buffer, $pos);
                    break;
                }
                $this->flushText($textAccum, $stack, $skipDepth, $writer);
                $next = $buffer[$pos + 1];

                if ($next === '!') {
                    if ($len - $pos < 9 && !$eof) {
                        $carry = substr($buffer, $pos);
                        break;
                    }
                    if (substr($buffer, $pos, 4) === '<!--') {
                        $advance = $this->consumeComment($buffer, $pos, $len, $eof, $skipDepth, $stack, $writer);
                    } elseif (substr($buffer, $pos, 9) === '<![CDATA[') {
                        $advance = $this->consumeCdata($buffer, $pos, $len, $eof, $skipDepth, $stack, $writer);
                    } else {
                        $advance = $this->consumeDeclaration($buffer, $pos, $len, $eof);
                    }
                    if ($advance === null) {
                        $carry = substr($buffer, $pos);
                        break;
                    }
                    $pos = $advance;
                    continue;
                }

                if ($next === '?') {
                    $advance = $this->consumePi($buffer, $pos, $len, $eof);
                    if ($advance === null) {
                        $carry = substr($buffer, $pos);
                        break;
                    }
                    $pos = $advance;
                    continue;
                }

                if ($next === '/') {
                    $advance = $this->consumeEndTag($buffer, $pos, $len, $eof, $stack, $skipDepth, $writer);
                    if ($advance === null) {
                        $carry = substr($buffer, $pos);
                        break;
                    }
                    $pos = $advance;
                    continue;
                }

                if (!(($next >= 'a' && $next <= 'z') || ($next >= 'A' && $next <= 'Z') || $next === '_' || $next === ':')) {
                    $textAccum .= '<';
                    $pos++;
                    continue;
                }

                $advance = $this->consumeStartTag($buffer, $pos, $len, $eof, $stack, $skipDepth, $removed, $writer);
                if ($advance === null) {
                    $carry = substr($buffer, $pos);
                    break;
                }
                $pos = $advance;
            }
        }

        return $removed;
    }

    /** @param list<string> $stack */
    private function consumeComment(string $buffer, int $pos, int $len, bool $eof, int $skipDepth, array $stack, OutputInterface $writer): ?int
    {
        $endIdx = strpos($buffer, '-->', $pos + 4);
        if ($endIdx === false) {
            if (!$eof) {
                return null;
            }
            if ($skipDepth === 0 && $stack !== []) {
                $writer->write('<!--' . substr($buffer, $pos + 4) . '-->');
            }
            return $len;
        }
        $comment = substr($buffer, $pos, $endIdx + 3 - $pos);
        // An HTML parser ends these comments earlier than an XML parser, which would expose the
        // rest of the comment as markup when the SVG is inlined into a page.
        $endsEarlyInHtml = preg_match('/^<!--(?:-?>)|--!>/', $comment) === 1;
        if ($skipDepth === 0 && $stack !== [] && !$endsEarlyInHtml) {
            $writer->write($comment);
        }
        return $endIdx + 3;
    }

    /** @param list<string> $stack */
    private function consumeCdata(string $buffer, int $pos, int $len, bool $eof, int $skipDepth, array $stack, OutputInterface $writer): ?int
    {
        $endIdx = strpos($buffer, ']]>', $pos + 9);
        if ($endIdx === false) {
            if (!$eof) {
                return null;
            }
            if ($skipDepth === 0 && $stack !== []) {
                $writer->write('<![CDATA[' . substr($buffer, $pos + 9) . ']]>');
            }
            return $len;
        }
        if ($skipDepth === 0 && $stack !== []) {
            $writer->write(substr($buffer, $pos, $endIdx + 3 - $pos));
        }
        return $endIdx + 3;
    }

    private function consumeDeclaration(string $buffer, int $pos, int $len, bool $eof): ?int
    {
        $i = $pos + 2;
        $depth = 0;
        $quote = null;
        while ($i < $len) {
            $ch = $buffer[$i];
            if ($quote !== null) {
                if ($ch === $quote) {
                    $quote = null;
                }
                $i++;
                continue;
            }
            if ($ch === '"' || $ch === "'") {
                $quote = $ch;
                $i++;
                continue;
            }
            if ($ch === '[') {
                $depth++;
                $i++;
                continue;
            }
            if ($ch === ']') {
                if ($depth > 0) {
                    $depth--;
                }
                $i++;
                continue;
            }
            if ($ch === '>' && $depth === 0) {
                return $i + 1;
            }
            $i++;
        }
        return $eof ? $len : null;
    }

    private function consumePi(string $buffer, int $pos, int $len, bool $eof): ?int
    {
        $endIdx = strpos($buffer, '?>', $pos + 2);
        if ($endIdx === false) {
            return $eof ? $len : null;
        }
        return $endIdx + 2;
    }

    /** @param list<string> $stack */
    private function consumeEndTag(string $buffer, int $pos, int $len, bool $eof, array &$stack, int &$skipDepth, OutputInterface $writer): ?int
    {
        $gtIdx = strpos($buffer, '>', $pos + 2);
        if ($gtIdx === false) {
            return $eof ? $len : null;
        }
        if ($skipDepth > 0) {
            $skipDepth--;
            return $gtIdx + 1;
        }
        if ($stack !== []) {
            $name = array_pop($stack);
            $writer->write('</' . $name . '>');
        }
        return $gtIdx + 1;
    }

    /** @param list<string> $stack */
    private function consumeStartTag(string $buffer, int $pos, int $len, bool $eof, array &$stack, int &$skipDepth, int &$removed, OutputInterface $writer): ?int
    {
        $nameEnd = $this->findTagNameEnd($buffer, $pos + 1, $len);
        if ($nameEnd === null) {
            return $eof ? $len : null;
        }
        $tail = $this->scanTagTail($buffer, $nameEnd, $len);
        if ($tail === null) {
            return $eof ? $len : null;
        }
        [$rawAttrs, $gtIdx] = $tail;
        $tagName = substr($buffer, $pos + 1, $nameEnd - ($pos + 1));
        $selfClosing = $buffer[$gtIdx - 1] === '/';
        $endPos = $gtIdx + 1;

        if ($skipDepth > 0) {
            if (!$selfClosing) {
                $skipDepth++;
            }
            return $endPos;
        }

        $colonPos = strrpos($tagName, ':');
        if (preg_match(self::XML_NAME_PATTERN, $tagName) !== 1 || in_array(strtolower($colonPos === false ? $tagName : substr($tagName, $colonPos + 1)), self::DISALLOWED_ELEMENTS, true)) {
            $removed++;
            if (!$selfClosing) {
                $skipDepth = 1;
            }
            return $endPos;
        }

        $keptAttrs = [];
        foreach ($rawAttrs as [$rawName, $rawValue]) {
            $lname = strtolower($rawName);
            $decoded = $this->decodeValue($rawValue);
            $attrColonPos = strrpos($lname, ':');
            $localName = $attrColonPos === false ? $lname : substr($lname, $attrColonPos + 1);

            if (str_starts_with($lname, 'on') || preg_match(self::XML_NAME_PATTERN, $rawName) !== 1) {
                $removed++;
                continue;
            }
            if (!str_starts_with($lname, 'xmlns:') && in_array($localName, self::URL_ATTRIBUTES, true) && (MarkupPolicy::isProtocolRelative($decoded) || !MarkupPolicy::hasAllowedScheme($decoded, self::ALLOWED_URL_SCHEMES))) {
                $removed++;
                continue;
            }
            if (in_array($lname, self::CSS_REFERENCE_ATTRIBUTES, true) && MarkupPolicy::hasExternalCssReference($decoded)) {
                $removed++;
                continue;
            }
            if ($lname === 'style' && MarkupPolicy::hasDangerousCss($decoded)) {
                $removed++;
                continue;
            }
            $keptAttrs[] = [$rawName, $decoded];
        }

        $out = '<' . $tagName;
        foreach ($keptAttrs as [$an, $av]) {
            $out .= ' ' . $an . '="' . $this->xmlEncode($av) . '"';
        }
        $out .= $selfClosing ? '/>' : '>';
        $writer->write($out);
        if (!$selfClosing) {
            $stack[] = $tagName;
        }

        return $endPos;
    }

    private function findTagNameEnd(string $buffer, int $pos, int $len): ?int
    {
        $i = $pos;
        while ($i < $len && !in_array($buffer[$i], self::NAME_STOP_CHARS, true)) {
            $i++;
        }
        return $i >= $len ? null : $i;
    }

    /** @return array{0: list<array{0: string, 1: string}>, 1: int}|null [attrs, gtIndex] */
    private function scanTagTail(string $buffer, int $pos, int $len): ?array
    {
        $attrs = [];
        $i = $pos;
        while (true) {
            while ($i < $len && in_array($buffer[$i], self::WHITESPACE_CHARS, true)) {
                $i++;
            }
            if ($i >= $len) {
                return null;
            }
            if ($buffer[$i] === '>') {
                return [$attrs, $i];
            }
            if ($buffer[$i] === '/') {
                if ($i + 1 >= $len) {
                    return null;
                }
                if ($buffer[$i + 1] === '>') {
                    return [$attrs, $i + 1];
                }
                $i++;
                continue;
            }

            $nameStart = $i;
            while ($i < $len && !in_array($buffer[$i], [' ', "\t", "\n", "\r", '=', '/', '>'], true)) {
                $i++;
            }
            if ($i >= $len) {
                return null;
            }
            $name = substr($buffer, $nameStart, $i - $nameStart);

            while ($i < $len && in_array($buffer[$i], self::WHITESPACE_CHARS, true)) {
                $i++;
            }
            if ($i >= $len) {
                return null;
            }

            $value = '';
            if ($buffer[$i] === '=') {
                $i++;
                while ($i < $len && in_array($buffer[$i], self::WHITESPACE_CHARS, true)) {
                    $i++;
                }
                if ($i >= $len) {
                    return null;
                }
                $quote = $buffer[$i];
                if ($quote === '"' || $quote === "'") {
                    $i++;
                    $closeIdx = strpos($buffer, $quote, $i);
                    if ($closeIdx === false) {
                        return null;
                    }
                    $value = substr($buffer, $i, $closeIdx - $i);
                    $i = $closeIdx + 1;
                } else {
                    $valStart = $i;
                    while ($i < $len && !in_array($buffer[$i], [' ', "\t", "\n", "\r", '>', '/'], true)) {
                        $i++;
                    }
                    if ($i >= $len) {
                        return null;
                    }
                    $value = substr($buffer, $valStart, $i - $valStart);
                }
            }
            $attrs[] = [$name, $value];
        }
    }

    /** @param list<string> $stack */
    private function flushText(string &$textAccum, array $stack, int $skipDepth, OutputInterface $writer): void
    {
        if ($textAccum !== '') {
            if ($skipDepth === 0 && $stack !== []) {
                $writer->write($this->xmlEncode($this->decodeValue($textAccum)));
            }
            $textAccum = '';
        }
    }

    private function decodeValue(string $raw): string
    {
        return html_entity_decode($raw, ENT_QUOTES | ENT_HTML5, 'UTF-8');
    }

    private function xmlEncode(string $decoded): string
    {
        return htmlspecialchars($decoded, ENT_QUOTES | ENT_XML1, 'UTF-8');
    }
}
