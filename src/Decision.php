<?php

declare(strict_types=1);

namespace AuthZero;

final readonly class Decision
{
    /** @param array<string, mixed> $context */
    public function __construct(
        public bool $allowed,
        public array $context = [],
    ) {
    }
}
