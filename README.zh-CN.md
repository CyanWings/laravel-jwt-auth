# Laravel JWT Auth（双 Token）

[English](README.md) | 简体中文

面向 Laravel 12 / 13 的认证方案：短期 **访问令牌（access token）** + 长期、可撤销的 **刷新令牌（refresh token）**。

不同于 `tymon/jwt-auth`，两种令牌使用**不同密钥**，并按完整生命周期管理：刷新令牌以哈希形式存储、
每次使用都会轮换；当重放（已被使用或已撤销）发生在宽限窗口之后时，会撤销整个令牌家族。

## 环境要求

- PHP >= 8.2（Laravel 13 需要 PHP >= 8.3）
- Laravel 12 或 13
- 数据库（默认）或 Redis 用于存储刷新令牌

## 安装

```bash
# 1. 安装扩展包
composer require cyan-wings/laravel-jwt-auth

# 2. 发布配置和迁移（两者都必须发布；包不会自动加载它们）
php artisan vendor:publish --tag=jwt-auth

#    ……或者只发布其中一项
php artisan vendor:publish --tag=jwt-auth-config
php artisan vendor:publish --tag=jwt-auth-migrations

# 3. 执行迁移（创建 refresh_tokens 表）
php artisan migrate

# 4. 生成 JWT_ACCESS_SECRET / JWT_REFRESH_SECRET 并写入 .env
#    （若已有 secret 值，会先确认）
php artisan jwt-auth:secrets

#    ……或者跳过确认直接覆盖
php artisan jwt-auth:secrets --force

# 5. 修改 .env / 配置后重建配置缓存（生产环境）
php artisan config:cache
```

说明：

- `.env` 不存在时，`jwt-auth:secrets` 会直接报错。
- 若存在 `.env.example`，会确保包含空的 `JWT_ACCESS_SECRET=`、`JWT_REFRESH_SECRET=`、`JWT_ACCESS_TTL=`、
  `JWT_REFRESH_TTL=` 占位项，且已有键不会重复添加。
- 如果配置未发布，任何令牌操作都会抛出 `ConfigurationException`，提示你先执行发布命令。
- 令牌有效期可通过 `JWT_ACCESS_TTL` 和 `JWT_REFRESH_TTL`（秒）自定义；留空则使用默认值（`900` / `1209600`）。

在 `config/auth.php` 中配置一个 guard：

```php
'guards' => [
    'api' => [
        'driver' => 'jwt',
        'provider' => 'users',
    ],
],
```

`api` 只是示例名称——用你在应用里定义的任意 guard 名即可（例如 `order`）。如果应用的默认 guard 不是
JWT guard，请设置 `JWT_AUTH_GUARD`，或在调用 `JwtAuth::attempt()` / `fromUser()` 时显式传入 guard 名。

用于签发令牌的模型（如 `User`）必须实现 `CyanWings\LaravelJwtAuth\Contracts\JWTSubject`：

```php
use CyanWings\LaravelJwtAuth\Contracts\JWTSubject;
use Illuminate\Foundation\Auth\User as Authenticatable;

class User extends Authenticatable implements JWTSubject
{
    public function getJWTIdentifier(): int|string
    {
        return $this->getKey();
    }

    /** @return array<string, mixed> */
    public function getJWTCustomClaims(): array
    {
        return []; // 合并进签发的访问令牌中的额外声明
    }
}
```

### 多 guard / 多模型

每个 guard 解析各自的 provider，所以可以让不同模型（如 `User` 和 `Admin`）分别认证：

```php
'guards' => [
    'api'   => ['driver' => 'jwt', 'provider' => 'users'],
    'admin' => ['driver' => 'jwt', 'provider' => 'admins'],
],

'providers' => [
    'users'  => ['driver' => 'eloquent', 'model' => App\Models\User::class],
    'admins' => ['driver' => 'eloquent', 'model' => App\Models\Admin::class],
],
```

令牌会携带 `provider` 声明，guard 只接受签发给自身 provider 的令牌。这样可避免同 id 的 `Admin` 令牌
在 `User` 的 guard 下被误认。两个模型都必须实现 `JWTSubject`。

guard 名称是任意的——`api` 和 `admin` 只是示例。一个叫 `order` 的 guard 只要配置方式相同就完全一样，
例如 `Auth::guard('order')->login($order)` 或 `JwtAuth::fromUser($order, 'order')`。

### 单点登录（每个 guard 只保留一个会话）

开启单个 guard 的单会话：

```dotenv
JWT_SINGLE_SIGN_ON=true
JWT_SINGLE_SIGN_ON_GUARDS=api,admin
```

开启后，在列表中的 guard 上成功登录，只会撤销**该 guard** 的旧会话，其他 guard 不受影响。旧会话已签发的
access token 也会立即失效，因为它的 token family 已不再活跃。未列出的 guard 保持普通的多会话行为。

## 使用

```php
use CyanWings\LaravelJwtAuth\Facades\JwtAuth;

// 登录：校验凭证并签发一对令牌。
$pair = JwtAuth::attempt(['email' => $request->email, 'password' => $request->password]);

if ($pair === null) {
    return response()->json(['message' => 'Invalid credentials'], 401);
}

return response()->json($pair->toArray());
// { token_type, access_token, expires_in, refresh_token, refresh_expires_in }

// 为已认证用户签发令牌。
$pair = JwtAuth::fromUser($user);

// 多 guard：显式传入 guard 名称。
$pair = JwtAuth::attempt(['email' => $admin->email, 'password' => $request->password], 'admin');
$pair = JwtAuth::fromUser($admin, 'admin');

// 刷新：消费传入的令牌并完成轮换。
$pair = JwtAuth::refresh($request->input('refresh_token'));

// 登出：撤销整个令牌家族。
JwtAuth::revoke($request->input('refresh_token'));

// 撤销用户的全部会话（改密、封号等）。
JwtAuth::revokeAll($user);
```

### 通过 guard 登录

也可以直接在 guard 上调用 `attempt()`。凭证错误返回 `false`，成功则返回包含令牌及有效期的数组：

```php
use Illuminate\Support\Facades\Auth;

$tokens = Auth::guard('api')->attempt([
    'email' => $request->input('email'),
    'password' => $request->input('password'),
]);

if ($tokens === false) {
    return response()->json(['message' => 'Invalid credentials'], 401);
}

return response()->json($tokens);
// { token_type, access_token, expires_in, refresh_token, refresh_expires_in }

// provider 支持的任何凭证字段都可以，例如手机号：
$tokens = Auth::guard('api')->attempt([
    'phone' => $request->input('phone'),
    'password' => $request->input('password'),
]);
```

如果已经自己完成用户查找与密码校验，可以直接用模型对象登录：

```php
$tokens = Auth::guard('api')->login($user);
```

传入的模型必须属于该 guard 的 provider；把 `Admin` 登进 `api` guard 会抛出 `ConfigurationException`。

使用 Laravel 内置的 auth 中间件保护路由：

```php
Route::middleware('auth:api')->get('/me', fn () => request()->user());
```

## 响应格式

```json
{
    "token_type": "Bearer",
    "access_token": "eyJ...",
    "expires_in": 900,
    "refresh_token": "eyJ...",
    "refresh_expires_in": 1209600
}
```

## 配置

| 配置项 | 环境变量 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `jwt-auth.access.secret` | `JWT_ACCESS_SECRET` | — | 访问令牌密钥（必填） |
| `jwt-auth.access.ttl` | `JWT_ACCESS_TTL` | `900` | 访问令牌有效期（秒） |
| `jwt-auth.refresh.secret` | `JWT_REFRESH_SECRET` | — | 刷新令牌密钥（必填） |
| `jwt-auth.refresh.ttl` | `JWT_REFRESH_TTL` | `1209600` | 刷新令牌有效期（秒） |
| `jwt-auth.refresh.reuse_grace_ttl` | `JWT_REUSE_GRACE_TTL` | `10` | 刚轮换的令牌可被重放并拿回同一替换令牌的秒数 |
| `jwt-auth.storage.driver` | `JWT_AUTH_STORAGE` | `database` | `database` 或 `redis` |
| `jwt-auth.storage.table` | — | `refresh_tokens` | 数据库驱动的表名 |
| `jwt-auth.storage.connection` | `JWT_AUTH_STORAGE_CONNECTION` | 默认连接 | 数据库连接名 |
| `jwt-auth.storage.redis_connection` | `JWT_AUTH_REDIS_CONNECTION` | 默认连接 | Redis 连接名 |
| `jwt-auth.storage.prefix` | — | `jwt_auth:` | Redis key 前缀 |
| `jwt-auth.single_sign_on.enabled` | `JWT_SINGLE_SIGN_ON` | `false` | 是否让指定 guard 只保留一个会话 |
| `jwt-auth.single_sign_on.guards` | `JWT_SINGLE_SIGN_ON_GUARDS` | — | 启用单点登录的 guard 名，逗号分隔 |
| `jwt-auth.provider` | `JWT_AUTH_PROVIDER` | — | 直接使用 `TokenService` 时的可选默认 provider |
| `jwt-auth.guard` | `JWT_AUTH_GUARD` | 应用默认 guard（仅当其 driver 为 jwt） | `JwtAuth` 管理器未指定 guard 时使用的 guard |

其他配置项：`access.algo` / `refresh.algo`（HMAC 算法，默认 `HS256`）、
`access.issuer` / `refresh.issuer`（`JWT_ISSUER`）、`access.leeway` / `refresh.leeway`
（`JWT_LEEWAY`，时钟漂移容差，单位秒）。

## 安全模型

- 访问令牌与刷新令牌使用**不同密钥**签名，并携带 `token_use` 声明，二者绝不可互相冒用。
- 令牌携带 `guard` 与 `provider` 声明；guard 会拒绝签发给其他 guard/provider 的令牌，避免跨模型身份碰撞。
- 只接受 HMAC 算法（`HS256`/`HS384`/`HS512`），避免算法混淆攻击。
- 刷新令牌以**哈希**（SHA-256）形式存储，使用 `hash_equals` 对比存储的指纹。
- 轮换 + 重放检测：超出宽限窗口后重放已使用或已撤销的令牌，会撤销整个令牌家族。
- **宽限窗口**：在 `reuse_grace_ttl` 秒内，已轮换的令牌可以被重放（并发请求、客户端重试），
  并拿回**同一个**替换后的刷新令牌，而不会让家族失效。超出窗口后按重放处理。将该值设为 `0` 可关闭。
- 数据库驱动下，消费旧令牌与写入新令牌在**同一个事务**中完成；存储失败会回滚，旧令牌仍可用（fail-safe）。
- `sub`、`jti`、`token_use`、`provider`、`iat`、`exp` 为必填声明；时钟漂移通过 `leeway` 配置。
- 无状态的访问令牌无法单独撤销——请保持其较短的 TTL，并在需要结束会话时撤销刷新令牌家族。

## 安全

漏洞请私下报告，见 [SECURITY.md](SECURITY.md)。自审清单和自动化检查结果见
[docs/security-audit.md](docs/security-audit.md)。本包**尚未**进行正式的第三方安全审计。

## Redis 驱动说明

Redis 驱动将每个刷新令牌存为带 TTL 的独立 key，另用少量标记 key 记录 `used`/`revoked` 状态，
并用集合维护家族/用户索引。TTL 与刷新令牌有效期一致，因此由 Redis 负责清理；`prune()` 为空操作。

轮换通过**单个 Lua 脚本**完成，消费旧令牌与写入替换令牌在一次往返内原子执行。由于 key 未使用
hash tag，在 Redis Cluster 下参与一次轮换的所有 key 必须落在同一个 slot；集群部署建议使用数据库驱动，
或将刷新令牌存储放在专用的单节点 Redis 上。

## 维护（数据库驱动）

过期的刷新令牌记录不会自动删除，建议把清理命令加入调度：

```php
// routes/console.php（Laravel 11+）或控制台 Kernel
$schedule->command('jwt-auth:prune')->daily();
```

```bash
# 删除已经过期的记录（默认）
php artisan jwt-auth:prune

# 过期后保留 7 天用于排查
php artisan jwt-auth:prune --days=7

# 调整每批删除数量（默认 1000）
php artisan jwt-auth:prune --chunk=500
```

Redis 驱动依靠 TTL 自动清理，`jwt-auth:prune` 在 Redis 下为空操作。

## 测试

```bash
composer test        # phpunit
composer analyse     # phpstan
composer cs          # php-cs-fixer（仅检查）
```

## 许可证

MIT。
