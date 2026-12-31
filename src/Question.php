<?php

declare(strict_types=1);

namespace AuthZero;

final readonly class Question implements \JsonSerializable
{
    /** @param array<string, mixed> $context */
    public function __construct(
        public Entity $subject,
        public Action $action,
        public Entity $resource,
        public array $context = [],
    ) {
    }

    public function jsonSerialize(): array
    {
        return ['subject' => $this->subject, 'action' => $this->action, 'resource' => $this->resource]
            + ($this->context === [] ? [] : ['context' => (object) $this->context]);
    }
}
