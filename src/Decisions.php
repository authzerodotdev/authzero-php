<?php

declare(strict_types=1);

namespace AuthZero;

use AuthZero\Internal\Encoding;

final readonly class Decisions
{
    private Service $service;
    private string $base;

    /**
     * @param string|array<string, mixed>|null $privateKey
     * @param list<string> $scopes
     * @param (callable(Http\Request): Http\Response)|null $http
     * @param (callable(): (int|float))|null $now
     */
    public function __construct(
        string $issuer,
        string $clientId,
        #[\SensitiveParameter] ?string $clientSecret = null,
        #[\SensitiveParameter] string|array|null $privateKey = null,
        ?string $resource = null,
        array $scopes = ['authzero:evaluate'],
        bool $dpop = false,
        ?Store $store = null,
        ?callable $http = null,
        ?callable $now = null,
    ) {
        $this->service = new Service($issuer, $clientId, $clientSecret, $privateKey, $resource ?? "{$issuer}/access", $scopes, $dpop, $store, $http, $now);
        $this->base = "{$issuer}/access/v1";
    }

    public function evaluate(Question $question): Decision
    {
        return self::decision($this->service->call('POST', "{$this->base}/evaluation", $question));
    }

    /**
     * @param list<Question> $questions
     * @return list<Decision>
     */
    public function evaluateAll(array $questions): array
    {
        if ($questions === []) {
            return [];
        }
        $said = $this->service->call('POST', "{$this->base}/evaluations", ['evaluations' => array_values($questions)]);
        $all = $said['evaluations'] ?? null;
        if (!is_array($all) || !array_is_list($all) || count($all) !== count($questions)) {
            throw new \RuntimeException('the answer holds no decision');
        }
        return array_map(self::decision(...), $all);
    }

    private static function decision(mixed $said): Decision
    {
        $context = is_array($said) ? $said['context'] ?? [] : null;
        if (!Encoding::isObject($context) || !is_bool($said['decision'] ?? null)) {
            throw new \RuntimeException('the answer holds no decision');
        }
        return new Decision($said['decision'], $context);
    }
}
