# Approval API. Every request must be SigV4-signed (AWS_IAM); the Lambda reads the caller's ARN from the
# request context and counts each distinct ARN once. See tools/approve.py.
resource "aws_apigatewayv2_api" "approvals" {
  name          = "${local.prefix}-approvals"
  protocol_type = "HTTP"
  description   = "Break-glass approvals (IAM-signed requests only)"
  tags          = local.tags
}

resource "aws_apigatewayv2_integration" "approvals" {
  api_id                 = aws_apigatewayv2_api.approvals.id
  integration_type       = "AWS_PROXY"
  integration_uri        = aws_lambda_function.approval.invoke_arn
  payload_format_version = "2.0"
  timeout_milliseconds   = 29000
}

resource "aws_apigatewayv2_route" "approvals" {
  api_id             = aws_apigatewayv2_api.approvals.id
  route_key          = "POST /approvals"
  authorization_type = "AWS_IAM"
  target             = "integrations/${aws_apigatewayv2_integration.approvals.id}"
}

resource "aws_cloudwatch_log_group" "api" {
  name              = "/aws/apigateway/${local.prefix}-approvals"
  retention_in_days = var.log_retention_days
  tags              = local.tags
}

resource "aws_apigatewayv2_stage" "approvals" {
  api_id      = aws_apigatewayv2_api.approvals.id
  name        = "$default"
  auto_deploy = true

  default_route_settings {
    throttling_burst_limit = 10
    throttling_rate_limit  = 5
  }

  access_log_settings {
    destination_arn = aws_cloudwatch_log_group.api.arn
    format = jsonencode({
      requestId = "$context.requestId"
      time      = "$context.requestTime"
      caller    = "$context.identity.userArn"
      sourceIp  = "$context.identity.sourceIp"
      route     = "$context.routeKey"
      status    = "$context.status"
      error     = "$context.error.message"
    })
  }

  tags = local.tags
}

resource "aws_lambda_permission" "approvals_api" {
  statement_id  = "AllowApprovalApi"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.approval.function_name
  principal     = "apigateway.amazonaws.com"
  source_arn    = "${aws_apigatewayv2_api.approvals.execution_arn}/*/POST/approvals"
}

locals {
  approval_api_url = "${trimsuffix(aws_apigatewayv2_stage.approvals.invoke_url, "/")}/approvals"
}
