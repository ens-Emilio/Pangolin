# terraform-provider-pangolin (#129)

Provider Terraform para ler segredos do cofre local/remoto Pangolin via CLI (`pangolin item get --field ... --json`) sem expor segredos em arquivos `.tfvars`.

## Uso

```hcl
data "external" "db_password" {
  program = ["pangolin", "item", "get", "Prod DB", "--field", "password", "--json"]
}
```
