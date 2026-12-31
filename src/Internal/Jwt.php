<?php

declare(strict_types=1);

namespace AuthZero\Internal;

use AuthZero\Algorithm;

final readonly class Jwt
{
    public const MAX_LENGTH = 16 << 10;

    private function __construct(
        public array $header,
        public array $claims,
        private string $message,
        private string $signature,
    ) {
    }

    public function __debugInfo(): array
    {
        return ['header' => $this->header];
    }

    public static function looksSigned(#[\SensitiveParameter] string $token): bool
    {
        return substr_count($token, '.') === 2;
    }

    public static function parse(#[\SensitiveParameter] string $token): ?self
    {
        $parts = explode('.', $token);
        if (count($parts) !== 3 || strlen($token) > self::MAX_LENGTH) {
            return null;
        }
        [$head, $payload, $signature] = array_map(Encoding::fromBase64Url(...), $parts);
        $header = $head === null ? null : Encoding::object($head);
        $claims = $payload === null ? null : Encoding::object($payload);
        if ($header === null || $claims === null || $signature === null || array_key_exists('crit', $header)) {
            return null;
        }
        return new self($header, $claims, "{$parts[0]}.{$parts[1]}", $signature);
    }

    public function is(string $type): bool
    {
        $typ = $this->header['typ'] ?? null;
        return is_string($typ) && preg_replace('~^application/~', '', strtolower($typ)) === $type;
    }

    public function algorithm(): ?Algorithm
    {
        $alg = $this->header['alg'] ?? null;
        return is_string($alg) ? Algorithm::tryFrom($alg) : null;
    }

    public function signedBy(?PublicKey $key): bool
    {
        $algorithm = $this->algorithm();
        return $key !== null && $algorithm !== null && $key->verifies($algorithm, $this->message, $this->signature);
    }
}
