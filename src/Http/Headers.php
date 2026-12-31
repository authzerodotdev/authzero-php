<?php

declare(strict_types=1);

namespace AuthZero\Http;

final class Headers
{
    /** @return list<string> */
    public static function all(#[\SensitiveParameter] array $headers, string $name): array
    {
        $found = [];
        foreach ($headers as $key => $value) {
            if (strcasecmp((string) $key, $name) === 0) {
                array_push($found, ...array_values(array_filter((array) $value, is_string(...))));
            }
        }
        return $found;
    }

    public static function one(#[\SensitiveParameter] array $headers, string $name): string
    {
        return implode(', ', self::all($headers, $name));
    }

    /** @return array<string, string> */
    public static function fromServer(#[\SensitiveParameter] array $server): array
    {
        $headers = [];
        foreach ($server as $name => $value) {
            if (is_string($value) && str_starts_with((string) $name, 'HTTP_')) {
                $headers[strtolower(strtr(substr($name, 5), '_', '-'))] = $value;
            }
        }
        if (!isset($headers['authorization']) && is_string($server['REDIRECT_HTTP_AUTHORIZATION'] ?? null)) {
            $headers['authorization'] = $server['REDIRECT_HTTP_AUTHORIZATION'];
        }
        return $headers;
    }
}
