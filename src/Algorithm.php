<?php

declare(strict_types=1);

namespace AuthZero;

enum Algorithm: string
{
    case ES256 = 'ES256';
    case ES384 = 'ES384';
    case RS256 = 'RS256';
    case PS256 = 'PS256';
    case EdDSA = 'EdDSA';

    public function available(): bool
    {
        return $this !== self::PS256 || (new \ReflectionFunction('openssl_verify'))->getNumberOfParameters() >= 6;
    }

    /** @return list<self> */
    public static function known(): array
    {
        return array_values(array_filter(self::cases(), static fn (self $a): bool => $a->available()));
    }
}
