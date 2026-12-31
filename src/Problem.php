<?php

declare(strict_types=1);

namespace AuthZero;

final class Problem extends \RuntimeException
{
    public readonly string $problemCode;
    public readonly string $title;
    public readonly string $detail;

    /** @param array<string, mixed>|null $body */
    public function __construct(
        public readonly int $status,
        public readonly ?array $body,
        public readonly int $retryAfter = 0,
    ) {
        $this->problemCode = self::first($body, 'code', 'error') ?: 'unknown';
        $this->title = self::first($body, 'title');
        $this->detail = self::first($body, 'detail', 'error_description') ?: self::list($body['problems'] ?? null);
        $says = $this->detail ?: $this->title;
        parent::__construct("{$status} {$this->problemCode}" . ($says === '' ? '' : ": {$says}"));
        $this->code = $this->problemCode;
    }

    private static function first(?array $body, string ...$names): string
    {
        foreach ($names as $name) {
            if (is_string($body[$name] ?? null) && $body[$name] !== '') {
                return $body[$name];
            }
        }
        return '';
    }

    private static function list(mixed $problems): string
    {
        $text = static fn (mixed $v): string => is_string($v) ? $v : '';
        $all = array_filter(is_array($problems) ? $problems : [], is_array(...));
        return implode('; ', array_map(static fn (array $p): string => $text($p['at'] ?? null) . ': ' . $text($p['message'] ?? null), $all));
    }
}
