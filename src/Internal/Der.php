<?php

declare(strict_types=1);

namespace AuthZero\Internal;

final class Der
{
    private const CURVES = [
        'P-256' => "\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07",
        'P-384' => "\x06\x05\x2b\x81\x04\x00\x22",
    ];
    private const EC = "\x06\x07\x2a\x86\x48\xce\x3d\x02\x01";
    private const RSA = "\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00";

    public static function ecPublic(string $curve, string $x, string $y): string
    {
        return self::pem('PUBLIC KEY', self::sequence(self::sequence(self::EC . self::CURVES[$curve]) . self::bits("\x04{$x}{$y}")));
    }

    public static function rsaPublic(string $n, string $e): string
    {
        return self::pem('PUBLIC KEY', self::sequence(self::sequence(self::RSA) . self::bits(self::sequence(self::integer($n) . self::integer($e)))));
    }

    public static function ecPrivate(string $curve, #[\SensitiveParameter] string $d): string
    {
        return self::pem('EC PRIVATE KEY', self::sequence(self::integer("\x01") . self::tagged(0x04, $d) . self::tagged(0xa0, self::CURVES[$curve])));
    }

    public static function rsaPrivate(#[\SensitiveParameter] string ...$numbers): string
    {
        return self::pem('RSA PRIVATE KEY', self::sequence(self::integer("\x00") . implode('', array_map(self::integer(...), $numbers))));
    }

    public static function fromRaw(string $signature): string
    {
        [$r, $s] = str_split($signature, intdiv(strlen($signature), 2));
        return self::sequence(self::integer($r) . self::integer($s));
    }

    public static function toRaw(string $der, int $size): string
    {
        $raw = '';
        $at = 2;
        foreach ([0, 1] as $_) {
            $length = ord($der[$at + 1]);
            $raw .= str_pad(ltrim(substr($der, $at + 2, $length), "\x00"), $size, "\x00", STR_PAD_LEFT);
            $at += 2 + $length;
        }
        if (strlen($raw) !== 2 * $size || self::fromRaw($raw) !== $der) {
            throw new \RuntimeException('the signature could not be written');
        }
        return $raw;
    }

    public static function pem(string $label, #[\SensitiveParameter] string $der): string
    {
        return "-----BEGIN {$label}-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END {$label}-----\n";
    }

    private static function sequence(#[\SensitiveParameter] string $content): string
    {
        return self::tagged(0x30, $content);
    }

    private static function bits(string $content): string
    {
        return self::tagged(0x03, "\x00{$content}");
    }

    private static function integer(#[\SensitiveParameter] string $bytes): string
    {
        $bytes = ltrim($bytes, "\x00");
        return self::tagged(0x02, $bytes === '' || ord($bytes[0]) >= 0x80 ? "\x00{$bytes}" : $bytes);
    }

    private static function tagged(int $tag, #[\SensitiveParameter] string $content): string
    {
        $length = strlen($content);
        $size = $length < 0x80 ? '' : ltrim(pack('N', $length), "\x00");
        return chr($tag) . ($size === '' ? chr($length) : chr(0x80 | strlen($size)) . $size) . $content;
    }
}
