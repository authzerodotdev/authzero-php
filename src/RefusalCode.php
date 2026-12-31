<?php

declare(strict_types=1);

namespace AuthZero;

enum RefusalCode: string
{
    case MissingToken = 'missing_token';
    case InvalidToken = 'invalid_token';
    case InvalidProof = 'invalid_dpop_proof';
    case InsufficientScope = 'insufficient_scope';
    case TimestampTooOld = 'timestamp_too_old';
    case TimestampTooNew = 'timestamp_too_new';
    case BadSignature = 'bad_signature';
    case DuplicateId = 'duplicate_id';
}
