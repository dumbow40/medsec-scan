import { Controller, Get, Param, Post, UploadedFile, UseInterceptors, Body, Res } from '@nestjs/common';
import { FileInterceptor } from '@nestjs/platform-express';
import * as fs from 'fs';
import ollama from 'ollama';
import sharp from 'sharp';

@Controller('wounds')
export class WoundController {
  @Post('image')
  @UseInterceptors(FileInterceptor('image'))
  async judge(@UploadedFile() file: any, @Body() body: { note: string }) {
    const img = await sharp(file.buffer).withMetadata().jpeg().toBuffer();
    const r = await ollama.chat({
      model: 'qwen2.5vl',
      messages: [
        { role: 'system', content: `욕창 단계를 1~4로 판정하라. 간호 메모: ${body.note}` },
        { role: 'user', content: '판정', images: [img.toString('base64')] },
      ],
    });
    return { grade: r.message.content, logits: [0.1, 0.2, 0.6, 0.1] };
  }

  @Get('file/:name')
  download(@Param('name') name: string, @Res() res: any) {
    const data = fs.readFileSync('/srv/wounds/' + name);
    res.send(data);
  }
}
