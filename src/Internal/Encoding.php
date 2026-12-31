<?php

declare(strict_types=1);

namespace AuthZero\Internal;

final class Encoding
{
    private const JSON = JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PRESERVE_ZERO_FRACTION;

    public static function fromBase64(#[\SensitiveParameter] string $s): ?string
    {
        $bytes = base64_decode($s, true);
        return $bytes !== false && base64_encode($bytes) === $s ? $bytes : null;
    }

    public static function toBase64Url(#[\SensitiveParameter] string $bytes): string
    {
        return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
    }

    public static function fromBase64Url(#[\SensitiveParameter] mixed $s): ?string
    {
        if (!is_string($s) || preg_match('/^[A-Za-z0-9_-]*$/D', $s) !== 1) {
            return null;
        }
        return self::fromBase64(strtr($s, '-_', '+/') . str_repeat('=', -strlen($s) & 3));
    }

    public static function hash(#[\SensitiveParameter] string $s): string
    {
        return self::toBase64Url(hash('sha256', $s, true));
    }

    public static function json(#[\SensitiveParameter] mixed $value): string
    {
        return json_encode($value, self::JSON);
    }

    public static function object(#[\SensitiveParameter] string $s): ?array
    {
        $value = str_starts_with(ltrim($s, " \t\r\n"), '{') ? json_decode($s, true) : null;
        return is_array($value) ? $value : null;
    }

    public static function isObject(mixed $value): bool
    {
        return is_array($value) && ($value === [] || !array_is_list($value));
    }
}
