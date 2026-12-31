<?php

declare(strict_types=1);

namespace AuthZero\Internal;

use AuthZero\Refusal;
use AuthZero\RefusalCode;
use AuthZero\Token;

final readonly class Claims
{
    private const LEEWAY = 30;
    private const LATEST = 2 ** 40;

    public function __construct(private string $issuer, private string $audience)
    {
    }

    public function read(array $c, bool $signed, int|float $now): Token
    {
        $actors = self::chain($c['act'] ?? null);
        if ($actors === null || !self::readable($c)) {
            self::refuse('the claims cannot be read');
        }
        [$exp, $iat, $nbf] = [self::seconds($c['exp'] ?? null), self::seconds($c['iat'] ?? null), self::seconds($c['nbf'] ?? null)];
        $jkt = $c['cnf']['jkt'] ?? null;
        if (($c['iss'] ?? null) !== $this->issuer && ($signed || array_key_exists('iss', $c))) {
            self::refuse('it is from another issuer');
        }
        if (!in_array($this->audience, (array) ($c['aud'] ?? []), true)) {
            self::refuse('it is for another audience');
        }
        if ($exp === null || $now >= $exp + ($signed ? self::LEEWAY : 0)) {
            self::refuse('it has expired');
        }
        if ($iat === null ? $signed || array_key_exists('iat', $c) : $iat > $now + self::LEEWAY) {
            self::refuse('it was not issued yet');
        }
        if ($nbf === null ? !in_array($c['nbf'] ?? 0, [0, 0.0], true) : $nbf > $now + self::LEEWAY) {
            self::refuse('it is not valid yet');
        }
        if ($signed && (self::text($c, 'sub') === '' || self::text($c, 'client_id') === '' || self::text($c, 'jti') === '')) {
            self::refuse('a claim is missing');
        }
        if (array_key_exists('cnf', $c) && (!is_array($c['cnf']) || !is_string($jkt) || $jkt === '' || count($c['cnf']) !== 1)) {
            self::refuse('it is bound in a way that cannot be checked');
        }
        return new Token(
            id: self::text($c, 'jti'),
            subject: self::text($c, 'sub'),
            clientId: self::text($c, 'client_id'),
            tenant: self::text($c, 'tenant_id'),
            scopes: array_values(array_filter(explode(' ', self::text($c, 'scope')), static fn (string $s): bool => $s !== '')),
            entitlements: $c['entitlements'] ?? [],
            actors: $actors,
            authorizationDetails: $c['authorization_details'] ?? [],
            issuedAt: $iat === null ? null : Grant::moment($iat),
            expiresAt: Grant::moment($exp),
            keyThumbprint: $jkt ?? '',
            claims: $c,
        );
    }

    public static function seconds(mixed $v): ?int
    {
        return (is_int($v) || is_float($v)) && $v > 0 && $v < self::LATEST ? (int) floor($v) : null;
    }

    private static function refuse(string $reason): never
    {
        throw new Refusal(RefusalCode::InvalidToken, $reason);
    }

    private static function text(array $c, string $name): string
    {
        return $c[$name] ?? '';
    }

    private static function readable(array $c): bool
    {
        foreach (['iss', 'sub', 'client_id', 'jti', 'tenant_id', 'scope'] as $name) {
            if (!is_string($c[$name] ?? '')) {
                return false;
            }
        }
        $aud = $c['aud'] ?? [];
        return (is_string($aud) || self::listOf($aud, is_string(...)))
            && self::listOf($c['entitlements'] ?? [], is_string(...))
            && self::listOf($c['authorization_details'] ?? [], Encoding::isObject(...));
    }

    private static function listOf(mixed $v, callable $fits): bool
    {
        return is_array($v) && array_is_list($v) && count(array_filter($v, $fits)) === count($v);
    }

    /** @return list<string>|null */
    private static function chain(mixed $actor): ?array
    {
        $out = [];
        for (; $actor !== null; $actor = $actor['act'] ?? null) {
            if (!Encoding::isObject($actor) || !is_string($actor['sub'] ?? '')) {
                return null;
            }
            $out[] = $actor['sub'] ?? '';
        }
        return $out;
    }
}
