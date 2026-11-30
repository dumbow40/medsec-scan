// medsec 규칙 시험 코드 — 일부러 취약하게 작성한 코드이며 실행용이 아니다.
import { Controller, Get, Post, Body, UseGuards, UseInterceptors, ValidationPipe } from '@nestjs/common';
import { FileInterceptor } from '@nestjs/platform-express';
import { JwtModule } from '@nestjs/jwt';
import { NestFactory } from '@nestjs/core';
import { SwaggerModule } from '@nestjs/swagger';
import helmet from 'helmet';

@Controller('wounds')
export class WoundController {
  // ruleid: medsec.nestjs.missing-guard
  @Get()
  list() { return []; }

  // ok: medsec.nestjs.missing-guard
  @UseGuards(JwtAuthGuard)
  @Get('mine')
  mine() { return []; }

  // ok: medsec.nestjs.missing-guard
  @Public()
  @Get('health')
  health() { return 'ok'; }

  @UseGuards(JwtAuthGuard)
  @Post('image')
  // ruleid: medsec.nestjs.upload-no-filter, medsec.nestjs.upload-no-size-limit
  @UseInterceptors(FileInterceptor('image'))
  upload(@Body() dto: any) { return dto; }

  @UseGuards(JwtAuthGuard)
  @Post('image-safe')
  // ok: medsec.nestjs.upload-no-filter, medsec.nestjs.upload-no-size-limit
  @UseInterceptors(FileInterceptor('image', { fileFilter: imageOnly, limits: { fileSize: 10 * 1024 * 1024 } }))
  uploadSafe(@Body() dto: any) { return dto; }
}

@UseGuards(JwtAuthGuard)
@Controller('patients')
export class PatientController {
  // ok: medsec.nestjs.missing-guard
  @Get()
  list() { return []; }
}

@Controller('auth')
export class AuthController {
  // ruleid: medsec.nestjs.missing-guard, medsec.nestjs.login-no-throttle
  @Post()
  login(@Body() dto: any) { return dto; }

  // ok: medsec.nestjs.login-no-throttle
  @Throttle({ default: { limit: 5, ttl: 60000 } })
  @Public()
  @Post()
  signin(@Body() dto: any) { return dto; }
}

// ruleid: medsec.nestjs.jwt-hardcoded-secret
export const jwtModule = JwtModule.register({
  secret: "super-secret-jwt-key-2026",
  signOptions: { expiresIn: '1h' },
});

export class JwtStrategy {
  constructor() {
    // ruleid: medsec.nestjs.jwt-ignore-expiration
    super({ jwtFromRequest: x, ignoreExpiration: true, secretOrKey: process.env.JWT_SECRET });
  }
}

export async function bootstrap() {
  // ruleid: medsec.nestjs.no-helmet
  const app = await NestFactory.create(AppModule);
  // ruleid: medsec.nestjs.validation-pipe-no-whitelist
  app.useGlobalPipes(new ValidationPipe({ transform: true }));
  // ok: medsec.nestjs.validation-pipe-no-whitelist
  app.useGlobalPipes(new ValidationPipe({ whitelist: true, forbidNonWhitelisted: true }));
  // ruleid: medsec.nestjs.swagger-always-on
  SwaggerModule.setup('docs', app, doc);
  if (process.env.NODE_ENV !== 'production') {
    // ok: medsec.nestjs.swagger-always-on
    SwaggerModule.setup('docs', app, doc);
  }
}

export async function bootstrapSafe() {
  // ok: medsec.nestjs.no-helmet
  const app = await NestFactory.create(AppModule);
  app.use(helmet());
}
