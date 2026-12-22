# LionIAM Go SDK

独立 Go module：`github.com/darkerjoe/lioniam/sdk/go`。

## 使用

```go
client, err := lioniam.NewClient(lioniam.ClientConfig{
    BaseURL: "https://iam.example.com",
    Token:   userAccessToken,
})
if err != nil { /* ... */ }

principal, err := client.Resolve(ctx, tenantID)
decision, err := client.Authorize(ctx, lioniam.AuthorizeRequest{
    TenantID: tenantID,
    Resource: lioniam.Resource{Type: "document", ID: "doc-1"},
    Action:   "read",
})
```

服务令牌用于 `/v1/grants`：

```go
serviceClient, _ := lioniam.NewClient(lioniam.ClientConfig{BaseURL: baseURL, Token: serviceAccessToken})
grant, err := serviceClient.CreateGrant(ctx, lioniam.CreateGrantRequest{
    TenantID: "tenant-id", ResourceType: "example.document", ResourceID: "doc-1",
    SubjectID: "user-id", PermissionKey: "example.document.read",
})
```

`TokenProvider` 可在每个请求前获取/刷新令牌；设置后优先于静态 `Token`。

## core.Authorizer 远程适配器

```go
authorizer := lioniam.NewAuthorizer(client)
var _ core.Authorizer = authorizer
```

适配器把 `core.AuthzRequest` 的 `Subject.TenantID`（缺失时回退 `Resource.TenantID`）映射为
`tenant_id`，把 `Resource.Type/ID/Attributes`、`Action` 与 `Context` 透传；响应映射回
`core.Decision`。v1 只支持 `subject_type=user`，且两种租户同时存在时必须一致。

## 范围

- Runtime API：resolve、authorize、authorize:batch、revision、grants 创建/列表/删除；
- `core.Authorizer` 远程适配器；
- 不包含框架内部导入，不依赖数据库；
- 管理 API（用户/租户/应用/审计等）客户端在本模块中尚未覆盖，当前由 HTTP 直连或后端用例覆盖。
