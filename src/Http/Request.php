<?php

declare(strict_types=1);

namespace AuthZero\Http;

final readonly class Request
{
    /** @param array<string, string> $headers */
    public function __construct(
        public string $method,
        public string $address,
        #[\SensitiveParameter] public array $headers = [],
        #[\SensitiveParameter] public ?string $body = null,
    ) {
    }

    public function __debugInfo(): array
    {
        return ['method' => $this->method, 'address' => $this->address, 'headers' => array_keys($this->headers)];
    }
}
