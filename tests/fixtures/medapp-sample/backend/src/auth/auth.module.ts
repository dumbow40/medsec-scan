import { Module } from '@nestjs/common';
import { JwtModule } from '@nestjs/jwt';

@Module({
  imports: [
    JwtModule.register({
      secret: "super-secret-jwt-key-2026",
      signOptions: { expiresIn: '7d' },
    }),
  ],
})
export class AuthModule {}
