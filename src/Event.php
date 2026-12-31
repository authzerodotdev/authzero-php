<?php

declare(strict_types=1);

namespace AuthZero;

use AuthZero\Internal\Encoding;

final readonly class Event
{
    /**
     * @param array<string, mixed> $data
     */
    public function __construct(
        public string $id,
        public string $source,
        public string $type,
        public string $subject,
        public ?\DateTimeImmutable $time,
        public string $application,
        public string $tenant,
        public int $sequence,
        public array $data,
    ) {
    }

    public static function read(string $body): self
    {
        $e = Encoding::object($body) ?? throw new \UnexpectedValueException('the body is not an event');
        $data = $e['data'] ?? [];
        if (!is_array($data)) {
            throw new \UnexpectedValueException('the body is not an event');
        }
        return new self(
            id: $e['id'] ?? '',
            source: $e['source'] ?? '',
            type: $e['type'] ?? '',
            subject: $e['subject'] ?? '',
            time: isset($e['time']) ? new \DateTimeImmutable($e['time']) : null,
            application: $e['applicationid'] ?? '',
            tenant: $e['orgid'] ?? '',
            sequence: $e['sequence'] ?? 0,
            data: $data,
        );
    }
}
