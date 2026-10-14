<#
Deploy one tool folder to AWS Lambda and print its public URL.
Usage (PowerShell, from repo root):  .\scripts\deploy.ps1 -Tool hello
Creates on first run: an IAM role the function runs as, the function, and a Function URL.
Later runs only upload the new code.
#>
param([Parameter(Mandatory)][string]$Tool)
# Not "Stop": in PowerShell 5.1 that turns the CLI's normal "not found" message into a crash.
$ErrorActionPreference = "Continue"
$fn   = "small-cloud-$Tool"
$role = "small-cloud-lambda-basic"
$zip  = Join-Path $env:TEMP "$fn.zip"

# 1. The role: what the function is allowed to do. Basic = write its own logs, nothing else.
$roleArn = aws iam get-role --role-name $role --query Role.Arn --output text 2>&1
if ($LASTEXITCODE -ne 0) {
    $roleArn = aws iam create-role --role-name $role `
        --assume-role-policy-document file://scripts/lambda-trust.json --query Role.Arn --output text
    aws iam attach-role-policy --role-name $role `
        --policy-arn arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole
    Start-Sleep 10   # new roles take a few seconds before Lambda can use them
}

# 2. Package the tool's folder as a zip.
Compress-Archive -Path "tools/$Tool/*" -DestinationPath $zip -Force

# 3. Create the function, or upload new code if it exists.
aws lambda get-function --function-name $fn 2>&1 | Out-Null
if ($LASTEXITCODE -eq 0) {
    aws lambda update-function-code --function-name $fn --zip-file "fileb://$zip" | Out-Null
} else {
    aws lambda create-function --function-name $fn --runtime python3.13 `
        --handler handler.lambda_handler --role $roleArn --zip-file "fileb://$zip" `
        --timeout 10 --memory-size 128 | Out-Null
    aws lambda wait function-active-v2 --function-name $fn
    # 4. A public HTTPS address. AuthType NONE = anyone with the URL (the gate comes in Week 3).
    aws lambda create-function-url-config --function-name $fn --auth-type NONE | Out-Null
    aws lambda add-permission --function-name $fn --statement-id public-url `
        --action lambda:InvokeFunctionUrl --principal "*" --function-url-auth-type NONE | Out-Null
    # Since late 2025 AWS also requires InvokeFunction, limited to calls that come through the URL.
    aws lambda add-permission --function-name $fn --statement-id public-url-invoke `
        --action lambda:InvokeFunction --principal "*" --invoked-via-function-url | Out-Null
}
Remove-Item $zip
aws lambda get-function-url-config --function-name $fn --query FunctionUrl --output text
