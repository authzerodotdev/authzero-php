<?php

declare(strict_types=1);

namespace AuthZero\Http;

final readonly class Response
{
    /** @param array<string, string|list<string>> $headers */
    public function __construct(
        public int $status,
        #[\SensitiveParameter] public array $headers = [],
        #[\SensitiveParameter] public string $body = '',
    ) {
    }

    public function __debugInfo(): array
    {
        return ['status' => $this->status, 'headers' => array_keys($this->headers)];
    }
}
