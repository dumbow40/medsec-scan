import { NestFactory } from '@nestjs/core';
import { ValidationPipe } from '@nestjs/common';
import { SwaggerModule, DocumentBuilder } from '@nestjs/swagger';
import { AppModule } from './app.module';

async function bootstrap() {
  const app = await NestFactory.create(AppModule);
  app.enableCors({ origin: true, credentials: true });
  app.useGlobalPipes(new ValidationPipe({ transform: true }));
  const doc = SwaggerModule.createDocument(app, new DocumentBuilder().setTitle('medapp').build());
  SwaggerModule.setup('docs', app, doc);
  await app.listen(3000);
}
bootstrap();
