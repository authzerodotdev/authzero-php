<?php

declare(strict_types=1);

namespace AuthZero\Internal;

use AuthZero\AccessToken;

final readonly class Grant
{
    public function __construct(
        public AccessToken $token,
        public int|float $until,
        public ?SigningKey $key,
    ) {
    }

    public static function read(?array $kept, bool $dpop): ?self
    {
        if ($kept === null || isset($kept['key']) !== $dpop) {
            return null;
        }
        $token = new AccessToken($kept['value'], $kept['type'], $kept['scopes'], self::moment($kept['expires']));
        return new self($token, $kept['until'], $dpop ? SigningKey::read($kept['key']) : null);
    }

    public function write(): array
    {
        return [
            'value' => $this->token->value(),
            'type' => $this->token->type,
            'scopes' => $this->token->scopes,
            'expires' => $this->token->expiresAt->getTimestamp(),
            'until' => $this->until,
            'key' => $this->key?->export(),
        ];
    }

    public static function moment(int|float $seconds): \DateTimeImmutable
    {
        return new \DateTimeImmutable('@' . (int) floor($seconds));
    }
}
