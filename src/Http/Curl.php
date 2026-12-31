<?php

declare(strict_types=1);

namespace AuthZero\Http;

final class Curl
{
    public const MAX_ANSWER = 4 << 20;
    private const TIMEOUT = 10_000;

    private ?\CurlHandle $handle = null;

    /** @param array<int, mixed> $options */
    public function __construct(#[\SensitiveParameter] private readonly array $options = [])
    {
    }

    public function __debugInfo(): array
    {
        return [];
    }

    public function __invoke(#[\SensitiveParameter] Request $request): Response
    {
        $headers = [];
        $body = '';
        $this->handle ??= curl_init();
        curl_reset($this->handle);
        $sent = ['Expect:'];
        foreach ($request->headers as $name => $value) {
            $sent[] = "{$name}: {$value}";
        }
        $options = [
            CURLOPT_URL => $request->address,
            CURLOPT_CUSTOMREQUEST => $request->method,
            CURLOPT_HTTPHEADER => $sent,
            CURLOPT_PROTOCOLS => str_starts_with(strtolower($request->address), 'https:') ? CURLPROTO_HTTPS : CURLPROTO_HTTP,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_PATH_AS_IS => true,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_VERBOSE => false,
            CURLOPT_HEADER => false,
            CURLOPT_HEADERFUNCTION => static function (\CurlHandle $_, string $line) use (&$headers): int {
                if (str_starts_with($line, 'HTTP/')) {
                    $headers = [];
                } elseif (str_contains($line, ':')) {
                    [$name, $value] = explode(':', $line, 2);
                    $headers[strtolower(trim($name))][] = trim($value);
                }
                return strlen($line);
            },
            CURLOPT_WRITEFUNCTION => static function (\CurlHandle $_, string $part) use (&$body): int {
                $body .= $part;
                return strlen($body) > self::MAX_ANSWER ? 0 : strlen($part);
            },
        ];
        if ($request->body !== null) {
            $options[CURLOPT_POSTFIELDS] = $request->body;
        } elseif ($request->method === 'HEAD') {
            $options[CURLOPT_NOBODY] = true;
        }
        if (!curl_setopt_array($this->handle, $options + $this->options + [CURLOPT_TIMEOUT_MS => self::TIMEOUT])) {
            throw new \RuntimeException('the request could not be prepared');
        }
        $done = curl_exec($this->handle);
        $host = parse_url($request->address, PHP_URL_HOST);
        if (strlen($body) > self::MAX_ANSWER) {
            throw new \RuntimeException("the answer of {$host} is too long");
        }
        if ($done === false) {
            throw new \RuntimeException("{$host} could not be asked: " . curl_strerror(curl_errno($this->handle)));
        }
        return new Response(curl_getinfo($this->handle, CURLINFO_RESPONSE_CODE), $headers, $body);
    }
}
