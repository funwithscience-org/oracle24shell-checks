param([string[]]$Files)
foreach ($f in $Files) {
  $t=$null;$e=$null; $ast=[System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path $f),[ref]$t,[ref]$e)
  "== $f  parse errors: $($e.Count)"
  $defined = @($ast.FindAll({$args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst]},$true) | % Name)
  $cmds = $ast.FindAll({$args[0] -is [System.Management.Automation.Language.CommandAst]},$true)
  $names = $cmds | % { $_.GetCommandName() } | ? { $_ -and $defined -notcontains $_ } | Sort-Object -Unique
  "  cmdlets: " + ($names -join ', ')
  foreach ($c in $cmds) { foreach ($el in $c.CommandElements) { if ($el -is [System.Management.Automation.Language.CommandParameterAst] -and $el.ParameterName -in 'Raw','NotePropertyName','NotePropertyValue','NotePropertyMembers','PipelineVariable','AsHashtable','Depth') { "  PS3+ param -$($el.ParameterName) line $($el.Extent.StartLineNumber)" } } }
  foreach ($c in $cmds) { if ($c.Extent.Text -match '-ErrorAction\s+Ignore') { "  -ErrorAction Ignore line $($c.Extent.StartLineNumber)" } }
  $ast.FindAll({$args[0] -is [System.Management.Automation.Language.TypeExpressionAst] -or $args[0] -is [System.Management.Automation.Language.ConvertExpressionAst]},$true) | % { $n = if ($_ -is [System.Management.Automation.Language.ConvertExpressionAst]) { $_.Type.TypeName.Name } else { $_.TypeName.Name }; if ($n -match '^(ordered|pscustomobject)$') { "  type [$n] line $($_.Extent.StartLineNumber)" } }
  $ast.FindAll({$args[0] -is [System.Management.Automation.Language.MemberExpressionAst]},$true) | % { $m = $_.Member.Extent.Text; if ($m -match '^(Is64BitOperatingSystem|Is64BitProcess|IsNullOrWhiteSpace|HasFlag|ForEach|Where|new|EnumerateFiles|ReadLines|TryParseExact)$') { "  member .$m line $($_.Extent.StartLineNumber)" } }
  $ast.FindAll({$args[0] -is [System.Management.Automation.Language.BinaryExpressionAst]},$true) | % { if ($_.Operator -in 'In','NotIn','Shl','Shr','Ccontains' -and $_.Operator -in 'In','NotIn','Shl','Shr') { "  operator -$($_.Operator) line $($_.Extent.StartLineNumber)" } }
  $ast.FindAll({$args[0] -is [System.Management.Automation.Language.VariableExpressionAst]},$true) | % { if ($_.VariablePath.UserPath -in 'PSItem') { "  `$PSItem line $($_.Extent.StartLineNumber)" }; if ($_.Extent.Text -like '$using:*') { "  using: line $($_.Extent.StartLineNumber)" } }
  $ast.FindAll({$args[0] -is [System.Management.Automation.Language.TypeDefinitionAst]},$true) | % { "  class line $($_.Extent.StartLineNumber)" }
  # Where-Object / ForEach-Object without a scriptblock (PS3 simplified syntax)
  foreach ($c in $cmds) { $n=$c.GetCommandName(); if ($n -in 'Where-Object','?','where','ForEach-Object','%','foreach') { if (-not ($c.CommandElements | ? { $_ -is [System.Management.Automation.Language.ScriptBlockExpressionAst] })) { "  simplified $n line $($c.Extent.StartLineNumber)" } } }
}
