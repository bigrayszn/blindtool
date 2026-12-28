param(
    [Parameter(Mandatory=$true)][ValidateSet('elements','read','selection','focused','atpoint','listtext')][string]$Op,
    [string]$Hwnd = '',
    [string]$Aid = '',
    [string]$Type = '',
    [string]$NameRegex = '',
    [int]$Index = 0,
    [int]$Max = 400,
    [int]$X = 0,
    [int]$Y = 0,
    [ValidateSet('auto','value','text')][string]$Source = 'auto'
)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes
try { Add-Type -AssemblyName WindowsBase } catch { }

function Rect-Of($el) {
    try {
        $r = $el.Current.BoundingRectangle
        if ($r.IsEmpty) { return $null }
        return ('{0},{1},{2},{3}' -f [int]$r.X, [int]$r.Y, [int]$r.Width, [int]$r.Height)
    } catch { return $null }
}

function Type-Of($el) {
    try { return ($el.Current.ControlType.ProgrammaticName -replace '^ControlType\.', '') } catch { return '' }
}

try {
    if ($Op -eq 'atpoint') {
        $el = $null
        try {
            $pt = New-Object System.Windows.Point -ArgumentList ([double]$X), ([double]$Y)
            $el = [System.Windows.Automation.AutomationElement]::FromPoint($pt)
        } catch { }
        if (-not $el) { '{"ok":false,"error":"no_element_at_point"}'; exit 0 }
        $obj = [ordered]@{
            ok = $true; type = (Type-Of $el); name = [string]$el.Current.Name
            automationId = [string]$el.Current.AutomationId; class = [string]$el.Current.ClassName
            rect = (Rect-Of $el); enabled = [bool]$el.Current.IsEnabled
            is_offscreen = [bool]$el.Current.IsOffscreen; has_value = $false; value_length = $null
            native_hwnd = ('0x{0:X}' -f [long]$el.Current.NativeWindowHandle)
        }
        $vp = $null
        if ($el.TryGetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern, [ref]$vp)) {
            try { $obj.has_value = $true; $obj.value_length = ([string]$vp.Current.Value).Length } catch { }
        }
        $obj | ConvertTo-Json -Compress
        exit 0
    }

    if ($Op -eq 'focused') {
        $f = [System.Windows.Automation.AutomationElement]::FocusedElement
        if (-not $f) { '{"ok":false,"error":"no_focused_element"}'; exit 0 }
        $obj = [ordered]@{
            ok = $true; type = (Type-Of $f); name = [string]$f.Current.Name
            automationId = [string]$f.Current.AutomationId; class = [string]$f.Current.ClassName
            rect = (Rect-Of $f); enabled = [bool]$f.Current.IsEnabled
            has_value = $false; value_length = $null; hwnd = ('0x{0:X}' -f [long]$f.Current.NativeWindowHandle)
        }
        $vp = $null
        if ($f.TryGetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern, [ref]$vp)) {
            try { $obj.has_value = $true; $obj.value_length = ([string]$vp.Current.Value).Length } catch { }
        }
        $obj | ConvertTo-Json -Compress
        exit 0
    }

    if (-not $Hwnd) { '{"ok":false,"error":"hwnd_required"}'; exit 0 }
    $h = [IntPtr]([Convert]::ToInt64($Hwnd, 16))
    $root = [System.Windows.Automation.AutomationElement]::FromHandle($h)
    if (-not $root) { '{"ok":false,"error":"no_uia_root"}'; exit 0 }

    if ($Op -eq 'selection') {
        $all = $root.FindAll([System.Windows.Automation.TreeScope]::Subtree, [System.Windows.Automation.Condition]::TrueCondition)
        $found = @()
        foreach ($el in $all) {
            try {
                $pat = $null
                if (-not $el.TryGetCurrentPattern([System.Windows.Automation.TextPattern]::Pattern, [ref]$pat)) { continue }
                $ct = Type-Of $el
                $sels = $pat.GetSelection()
                $selsOut = @()
                foreach ($r in $sels) {
                    $deg = $true
                    try {
                        $deg = ($r.CompareEndpoints([System.Windows.Automation.Text.TextPatternRangeEndpoint]::Start, $r, [System.Windows.Automation.Text.TextPatternRangeEndpoint]::End) -eq 0)
                    } catch { }
                    $selsOut += [ordered]@{ degenerate = [bool]$deg }
                }
                $found += [ordered]@{
                    type = $ct; automationId = [string]$el.Current.AutomationId
                    has_text_pattern = $true; selection_count = $sels.Count; selections = $selsOut
                }
                if ($found.Count -ge 8) { break }
            } catch { }
        }
        [ordered]@{ ok = $true; hwnd = $Hwnd; count = $found.Count; elements = $found } | ConvertTo-Json -Depth 6 -Compress
        exit 0
    }

    $all = $root.FindAll([System.Windows.Automation.TreeScope]::Subtree, [System.Windows.Automation.Condition]::TrueCondition)

    if ($Op -eq 'elements') {
        $typeFilter = if ($Type) { $Type -split ',' } else { $null }
        $rows = @()
        foreach ($el in $all) {
            try {
                $ct = Type-Of $el
                if ($typeFilter -and ($ct -notin $typeFilter)) { continue }
                $n = [string]$el.Current.Name
                if ($NameRegex -and ($n -notmatch $NameRegex)) { continue }
                $aid = [string]$el.Current.AutomationId
                if ($Aid -and ($aid -notmatch $Aid)) { continue }
                $obj = [ordered]@{
                    type = $ct; name = $n; automationId = $aid; class = [string]$el.Current.ClassName
                    rect = (Rect-Of $el); enabled = [bool]$el.Current.IsEnabled
                    is_offscreen = [bool]$el.Current.IsOffscreen; has_value = $false; value_length = $null
                }
                $vp = $null
                if ($el.TryGetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern, [ref]$vp)) {
                    try { $obj.has_value = $true; $obj.value_length = ([string]$vp.Current.Value).Length } catch { }
                }
                $rows += $obj
                if ($rows.Count -ge $Max) { break }
            } catch { }
        }
        [ordered]@{ ok = $true; hwnd = $Hwnd; count = $rows.Count; elements = @($rows) } | ConvertTo-Json -Depth 6 -Compress
        exit 0
    }

    if ($Op -eq 'listtext') {
        $ltTypes = @('ListItem','DataItem','TreeItem')
        $names = @()
        foreach ($el in $all) {
            try {
                $ct = Type-Of $el
                if ($ct -notin $ltTypes) { continue }
                if ($el.Current.IsOffscreen) { continue }
                $n = [string]$el.Current.Name
                if ($n) { $names += $n }
                if ($names.Count -ge $Max) { break }
            } catch { }
        }
        $ltText = ($names -join "`n")
        $ltB64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($ltText))
        [ordered]@{ ok = $true; hwnd = $Hwnd; source = 'listtext'; type = 'ListItem'; automationId = ''; count = $names.Count; chars = $ltText.Length; b64 = $ltB64 } | ConvertTo-Json -Compress
        exit 0
    }

    # Op = read
    $typeFilter = if ($Type) { $Type -split ',' } else { @('Document','Edit','ComboBox') }
    $seen = 0
    $lastErr = ''
    foreach ($el in $all) {
        try {
            $ct = Type-Of $el
            if ($ct -notin $typeFilter) { continue }
            $aid = [string]$el.Current.AutomationId
            if ($Aid -and ($aid -notmatch $Aid)) { continue }
            if ($seen -lt $Index) { $seen++; continue }
            $text = $null; $used = $null
            $vp = $null; $tp = $null
            if ($Source -ne 'text') {
                if ($el.TryGetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern, [ref]$vp)) {
                    try { $text = [string]$vp.Current.Value; $used = 'value' } catch { $lastErr = $_.Exception.Message }
                }
            }
            if ($null -eq $text -and $Source -ne 'value') {
                if ($el.TryGetCurrentPattern([System.Windows.Automation.TextPattern]::Pattern, [ref]$tp)) {
                    try { $text = [string]$tp.DocumentRange.GetText(-1); $used = 'text' } catch { $lastErr = $_.Exception.Message }
                }
            }
            if ($null -eq $text) { $seen++; continue }
            $b64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($text))
            [ordered]@{
                ok = $true; hwnd = $Hwnd; source = $used; type = $ct; automationId = $aid
                chars = $text.Length; b64 = $b64
            } | ConvertTo-Json -Compress
            exit 0
        } catch { $lastErr = $_.Exception.Message }
    }
    [ordered]@{ ok = $false; error = 'no_readable_element'; detail = $lastErr; hwnd = $Hwnd; aid = $Aid; type = $Type } | ConvertTo-Json -Compress
} catch {
    [ordered]@{ ok = $false; error = 'uia_exception'; detail = $_.Exception.Message } | ConvertTo-Json -Compress
}
