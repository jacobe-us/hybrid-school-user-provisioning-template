BeforeAll {
    # Import only named function bodies. Never run deployment entry points.
    $source = Join-Path $PSScriptRoot '../New-HybridSchoolUser.ps1'
    $tokens = $null
    $errors = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile($source, [ref]$tokens, [ref]$errors)
    if ($errors.Count) { throw $errors[0].Message }
    foreach ($name in @('Test-SameText', 'ConvertTo-UsernamePart', 'Test-StageBefore', 'Get-JournalPath', 'Save-Journal')) {
        $fn = $ast.Find({ param($node)
            $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name
        }, $true)
        if (!$fn) { throw "Missing function $name" }
        . ([scriptblock]::Create($fn.Extent.Text))
    }
    # Use the script's own stage list so the tests follow it.
    $stageList = $ast.Find({ param($node)
        $node -is [Management.Automation.Language.AssignmentStatementAst] -and $node.Left.Extent.Text -eq '$script:StageOrder'
    }, $true)
    if (!$stageList) { throw 'Missing $script:StageOrder' }
    . ([scriptblock]::Create($stageList.Extent.Text))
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
    It 'starts at Planned and ends at Complete' {
        $script:StageOrder[0] | Should -BeExactly 'Planned'
        $script:StageOrder[-1] | Should -BeExactly 'Complete'
        @($script:StageOrder | Select-Object -Unique).Count | Should -Be $script:StageOrder.Count
    }
    It 'runs only unfinished steps' {
        Test-StageBefore @{Stage='ADCreated'} 'ADPasswordSet' | Should -BeTrue
        Test-StageBefore @{Stage='Activating'} 'GoogleCreated' | Should -BeFalse
        Test-StageBefore @{Stage='Complete'} 'Complete' | Should -BeFalse
    }
    It 'rejects damaged or incorrectly cased stages' {
        { Test-StageBefore @{Stage='planned'} 'Complete' } | Should -Throw
        { Test-StageBefore @{Stage='Planned'} 'Missing' } | Should -Throw
    }
    It 'does not repeat a stage that just completed' {
        foreach ($stage in $script:StageOrder) {
            Test-StageBefore @{Stage=$stage} $stage | Should -BeFalse
        }
    }
    It 'stops if the journal has no stage' {
        { Test-StageBefore @{} 'ADCreated' } | Should -Throw
    }
    It 'checks both directions across every pair of stages' {
        for ($i=0; $i -lt $script:StageOrder.Count; $i++) {
            for ($j=0; $j -lt $script:StageOrder.Count; $j++) {
                Test-StageBefore @{Stage=$script:StageOrder[$i]} $script:StageOrder[$j] | Should -Be ($i -lt $j)
            }
        }
    }
}
Describe 'Journal writes' {
    It 'replaces an existing journal without a backup file' {
        $script:JournalDir = $TestDrive
        $state = [pscustomobject]@{ Username = 'testuser1'; Stage = 'Planned' }
        Set-Content -LiteralPath (Get-JournalPath 'testuser1') -Value '{}'
        $state.Stage = 'ADCreated'
        { Save-Journal $state } | Should -Not -Throw
        (Get-Content -LiteralPath (Get-JournalPath 'testuser1') -Raw | ConvertFrom-Json).Stage | Should -BeExactly 'ADCreated'
        Test-Path -LiteralPath ((Get-JournalPath 'testuser1') + '.tmp') | Should -BeFalse
    }
}

Describe 'Resume checks the stage before archiving' {
    BeforeAll {
        foreach ($name in 'Read-Journal','Invoke-Resume') {
            $fn = $ast.Find({ param($node)
                $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name
            }, $true)
            . ([scriptblock]::Create($fn.Extent.Text))
        }
        function Move-Journal { throw 'Unexpected archive attempt' }
    }
    It 'rejects lowercase complete and leaves the journal in place' {
        $script:JournalDir = $TestDrive
        $ResumeUser = 'testuser1'
        $JournalVersion = 1
        $path = Get-JournalPath $ResumeUser
        @{Username=$ResumeUser; Stage='complete'; Version=1} | ConvertTo-Json | Set-Content -LiteralPath $path
        { Invoke-Resume } | Should -Throw '*not recognized*'
        Test-Path -LiteralPath $path | Should -BeTrue
    }
}
