<?php

declare(strict_types=1);

namespace CyanWings\LaravelJwtAuth\Support;

enum TokenType: string
{
    case Access = 'access';
    case Refresh = 'refresh';
}
