<a href="https://authzero.dev"><picture><source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/authzerodotdev/authzerodotdev/main/logo-light.png"><img src="https://raw.githubusercontent.com/authzerodotdev/authzerodotdev/main/logo-dark.png" alt="AuthZero" width="228"></picture></a>

# AuthZero for PHP

This library connects a PHP program to [AuthZero](https://authzero.dev). It has six parts, and each works alone. It has no dependencies.

| Part | What it does |
| --- | --- |
| `Verifier` | Checks the access tokens your API receives, with scopes, DPoP and the metadata that MCP clients look for |
| `Webhooks` | Checks deliveries with a secret, a public key or the published keys of the endpoint |
| `Service` | Gets access tokens for a service with a secret or a private key, and keeps them until shortly before they end |
| `Decisions` | Asks whether somebody may do something, with AuthZEN |
| `Management` | Calls the management API and turns its problems into errors |
| `McpServers` | Turns APIs into MCP servers. You get it from `Management` |

```sh
composer require authzerodotdev/authzero
```

## Protect an API

```php
use AuthZero\Http\Headers;
use AuthZero\Verifier;

$verifier = new Verifier(
    issuer: 'https://YOUR-APPLICATION.authzero.dev',
    audience: 'https://api.example.com',
    scopes: ['invoices:read'],
    store: $store,
);

$headers = Headers::fromServer($_SERVER);
try {
    $token = $verifier->verifyRequest($_SERVER['REQUEST_METHOD'], $_SERVER['REQUEST_URI'], $headers, ['invoices:read']);
} catch (Throwable $error) {
    $verifier->refusal($error, ['invoices:read'], $headers)->send();
    exit;
}
echo "read by {$token->subject}";
```

Answer requests to `$verifier->metadataPath` with `$verifier->serveMetadata()->send()`.

In a framework, give `verifyRequest` the method, the address and the headers of its request. A header is text or a list of texts. `refusal` and `serveMetadata` return an `Answer` with `status`, `headers` and `body`, which you turn into the answer of the framework.

The other parts are shown in the [documentation](https://developers.authzero.dev/sdks).

## You need a store

PHP forgets everything after each request. **With PHP-FPM, or PHP inside a web server, you need a store that all requests share.** Without one:

- a verifier loads the keys again for every request, and a service asks for a new token every time;
- used proofs and webhooks cannot be remembered. The library does not pretend: `Webhooks` and `requireDPoP` throw a `LogicException` when you create them, and a token that is bound to a key gets `503`.

On the command line, which includes workers that keep running, the memory of the process is the default. If you have several processes, give them one store too. `new MemoryStore()` says that you know better.

A store has four functions. This one uses APCu, which all requests on one server share. For several servers, write the same four functions for a database or a cache that all of them reach.

```php
use AuthZero\Store;

final class ApcuStore implements Store
{
    public function get(string $key): ?string
    {
        $value = apcu_fetch($key);
        return is_string($value) ? $value : null;
    }

    public function set(string $key, #[SensitiveParameter] string $value, int $seconds): void
    {
        apcu_store($key, $value, $seconds);
    }

    public function add(string $key, int $seconds): bool
    {
        return apcu_add($key, 1, $seconds);
    }

    public function remove(string $key): void
    {
        apcu_delete($key);
    }
}
```

- `add` answers `true` only if the key is new **and** is now remembered, in one step. If it cannot remember, it answers `false` or throws, and the request is refused.
- An entry of `add` has to stay until its time is over. A store that drops entries early when it is full, or that you empty, lets a proof through again within its 2 minutes, or a webhook within its 5. The library cannot see that. Give the store enough memory.
- All other entries may get lost at any time. Then AuthZero is asked again.
- Access tokens, the key that they are bound to and answers about tokens are encrypted with a key made from your credential. Whoever reads the store learns none of them, and an entry that was changed is not used.
- The published keys of the issuer are not secret and not encrypted. Whoever can **write** to the store can put in a key of their own. Share it only with programs that you trust as much as this one.

## What it checks

- The token is an access token by its type, so an ID token is refused. It is signed with `ES256` or `RS256` by a key that the issuer publishes. `algorithms` changes the list.
- The issuer and the audience are exactly the ones you named. The token has not ended. Clocks may differ by 30 seconds.
- A token that is bound to a key comes with a proof for this request, and the proof was not used before. `requireDPoP` refuses all other tokens.
- A token that is not a JWT is sent to the introspection endpoint if you gave a `clientId` with a `clientSecret` or a `privateKey`. Otherwise it is refused.

The address in a proof is compared with the origin of `audience` and the path of the request, character by character. If a proxy in front of your API changes the path, proofs do not fit.

`PS256` needs PHP 8.6, because older versions cannot check the length of its salt. Before that, the library does not offer it.

## Errors

A `Refusal` means that a token or a delivery is not good. Its `refusalCode` is stable. A `Problem` is an answer of AuthZero with an error, with `status`, `problemCode`, `detail` and, after a `429`, `retryAfter` in seconds. Every other `RuntimeException` means that AuthZero could not be asked. An `InvalidArgumentException` is a mistake in the settings. No error contains a token or a secret, and secrets are hidden in stack traces and in `var_dump`.

A decision with an error is never a yes: `evaluate` throws. Ask for `->allowed`. The decision itself is an object, and PHP takes every object for true.

## Webhooks need the unchanged body

Give `verify` or `handle` the body as it arrived, from `php://input`. `handle` calls your function once for each event and returns an `Answer`. If your function throws, the answer is `500`, and AuthZero sends the event again. The error goes no further, so write it to your log in your function.

## Requests

The library sends requests with curl, follows no redirects and waits 10 seconds. For a proxy or your own certificate authority, give options of curl: `http: new Curl([CURLOPT_PROXY => 'http://proxy.example.com'])`. They cannot switch off the check of certificates. To use another client, give `http` a function that takes a `Request` and returns a `Response` and that follows no redirects. `now` replaces the clock with a function that returns seconds.

An empty PHP array inside a body becomes an empty list. If the API expects an empty object there, use `new stdClass()`.

## Requirements

PHP 8.2 or later on a system with 64 bits, with the extensions curl, json, mbstring, openssl and sodium. Private keys are PKCS #8 PEM or JWK. Addresses have to use HTTPS, except on your own computer. Without Composer, load `autoload.php`.

Run the tests with `php tests/run.php`.

Questions and security reports: [isroil@authzero.dev](mailto:isroil@authzero.dev). The license is [Apache 2.0](LICENSE).
