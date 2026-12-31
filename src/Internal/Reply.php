<?php

declare(strict_types=1);

namespace AuthZero\Internal;

use AuthZero\Http\Headers;
use AuthZero\Problem;

final readonly class Reply
{
    public function __construct(
        public int $status,
        private array $headers,
        #[\SensitiveParameter] public string $body,
    ) {
    }

    public function __debugInfo(): array
    {
        return ['status' => $this->status];
    }

    public function object(): ?array
    {
        return Encoding::object($this->body);
    }

    public function problem(): Problem
    {
        $seconds = Headers::one($this->headers, 'retry-after');
        return new Problem($this->status, $this->object(), preg_match('/^[0-9]{1,9}$/D', $seconds) === 1 ? (int) $seconds : 0);
    }
}
