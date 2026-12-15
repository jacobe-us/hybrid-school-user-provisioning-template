BeforeAll {
    # Import only named function bodies. Never run deployment entry points.
    $source = Join-Path $PSScriptRoot '../New-HybridSchoolUser.ps1'
    $tokens = $null
    $errors = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile($source, [ref]$tokens, [ref]$errors)
    if ($errors.Count) { throw $errors[0].Message }
    foreach ($name in @('Test-SameText', 'ConvertTo-UsernamePart', 'Test-StageBefore')) {
        $fn = $ast.Find({ param($node)
            $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name
        }, $true)
        if (!$fn) { throw "Missing function $name" }
        . ([scriptblock]::Create($fn.Extent.Text))
    }
}

Describe 'Identity normalization' {
    It 'removes accents and punctuation for a username' {
        ConvertTo-UsernamePart ("Ren" + [char]233 + "-O'Neil") | Should -BeExactly 'reneoneil'
    }
    It 'accepts surrounding spaces but preserves case for verification' {
        Test-SameText ' Lee ' 'Lee' | Should -BeTrue
        Test-SameText 'Lee' 'lee' | Should -BeFalse
    }
}
Describe 'Recovery ordering' {
    BeforeAll { $script:StageOrder = @('Planned','ADCreated','ADPasswordSet','ADGroupsVerified','GoogleCreated','Activating','Complete') }
    It 'runs only unfinished steps' {
        Test-StageBefore @{Stage='ADCreated'} 'ADPasswordSet' | Should -BeTrue
        Test-StageBefore @{Stage='Activating'} 'GoogleCreated' | Should -BeFalse
        Test-StageBefore @{Stage='Complete'} 'Complete' | Should -BeFalse
    }
    It 'rejects damaged or incorrectly cased stages' {
        { Test-StageBefore @{Stage='planned'} 'Complete' } | Should -Throw
        { Test-StageBefore @{Stage='Planned'} 'Missing' } | Should -Throw
    }
}
