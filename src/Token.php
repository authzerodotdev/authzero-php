<?php

declare(strict_types=1);

namespace AuthZero;

final readonly class Token
{
    /**
     * @param list<string> $scopes
     * @param list<string> $entitlements
     * @param list<string> $actors
     * @param list<array<string, mixed>> $authorizationDetails
     * @param array<string, mixed> $claims
     */
    public function __construct(
        public string $id,
        public string $subject,
        public string $clientId,
        public string $tenant,
        public array $scopes,
        public array $entitlements,
        public array $actors,
        public array $authorizationDetails,
        public ?\DateTimeImmutable $issuedAt,
        public \DateTimeImmutable $expiresAt,
        public string $keyThumbprint,
        public array $claims,
    ) {
    }

    public function has(string $scope): bool
    {
        return in_array($scope, $this->scopes, true);
    }
}
