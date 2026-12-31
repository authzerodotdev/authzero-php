<?php

declare(strict_types=1);

namespace AuthZero;

final readonly class AccessToken
{
    private \SensitiveParameterValue $value;

    /** @param list<string> $scopes */
    public function __construct(
        #[\SensitiveParameter] string $value,
        public string $type,
        public array $scopes,
        public \DateTimeImmutable $expiresAt,
    ) {
        $this->value = new \SensitiveParameterValue($value);
    }

    public function value(): string
    {
        return $this->value->getValue();
    }
}
