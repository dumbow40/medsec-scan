import { Body, Controller, Post } from '@nestjs/common';

@Controller('auth')
export class AuthController {
  @Post('login')
  login(@Body() dto: { email: string; password: string }) {
    console.log('login attempt', dto.email, dto.password);
    return { ok: true };
  }
}
