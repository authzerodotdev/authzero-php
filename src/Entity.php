<?php

declare(strict_types=1);

namespace AuthZero;

final readonly class Entity implements \JsonSerializable
{
    /** @param array<string, mixed> $properties */
    public function __construct(
        public string $type,
        public string $id,
        public array $properties = [],
    ) {
    }

    public function jsonSerialize(): array
    {
        return ['type' => $this->type, 'id' => $this->id] + ($this->properties === [] ? [] : ['properties' => (object) $this->properties]);
    }
}
