export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly extraHeaders: Record<string, string>;

  constructor(
    status: number,
    code: string,
    message: string,
    extraHeaders: Record<string, string> = {},
  ) {
    super(message);
    this.status = status;
    this.code = code;
    this.extraHeaders = extraHeaders;
  }
}

export function badRequest(code: string, message: string): ApiError {
  return new ApiError(400, code, message);
}

export function unauthorized(code: string, message: string): ApiError {
  return new ApiError(401, code, message);
}

export function forbidden(code: string, message: string): ApiError {
  return new ApiError(403, code, message);
}

export function notFound(code: string, message: string): ApiError {
  return new ApiError(404, code, message);
}

export function conflict(code: string, message: string): ApiError {
  return new ApiError(409, code, message);
}

export function tooManyRequests(message: string, retryAfterSecs?: number): ApiError {
  const headers: Record<string, string> =
    retryAfterSecs !== undefined ? { 'Retry-After': String(Math.max(1, retryAfterSecs)) } : {};
  return new ApiError(429, 'RATE_LIMITED', message, headers);
}
