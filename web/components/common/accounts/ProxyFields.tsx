'use client';

import {Globe} from 'lucide-react';
import {Input} from '@/components/ui/input';
import {Label} from '@/components/ui/label';
import {Switch} from '@/components/ui/switch';
import {useT} from '@/lib/i18n/provider';

/**
 * 账号级出站代理的输入区（扫码添加弹窗与「代理设置」弹窗共用）。
 *
 * 为什么要有代理：上游对同一出口 IP 上的多账号轮换有天然的风控聚合
 * （同 IP 高频、同 IP 多账号是最明显的机器特征）。代理是**账号级**设置——
 * 命中后该账号的全部出站请求（聊天 / 刷新 Token / 签到 / 查余额 / 模型探测）
 * 都从该代理发出，于是每个账号可以有自己的出口 IP。
 *
 * 输入框语义（与后端 `set_account_proxy` 对齐）：
 *   · 留空 + 已有地址  → 保留原地址（只想改开关，不想重敲一遍带密码的 URL）
 *   · 留空 + 无地址    → 启用时不生效，保存前由调用方拦下（`proxy.urlRequired`）
 *   · 填了地址         → 整条替换
 *   · 「清除代理」     → 删掉代理配置（回到直连）
 * 地址里常带 `user:pass`，所以**永远不回显明文**，只把脱敏值当占位符提示。
 */
export function ProxyFields({
  enabled,
  onEnabledChange,
  url,
  onUrlChange,
  existingMasked = '',
  idPrefix = 'proxy',
}: {
  enabled: boolean;
  onEnabledChange: (v: boolean) => void;
  url: string;
  onUrlChange: (v: string) => void;
  /** 当前已配置的代理地址（脱敏）；空串 = 尚未配置 */
  existingMasked?: string;
  idPrefix?: string;
}) {
  const t = useT();
  const inputId = `${idPrefix}-url`;
  return (
    <div className="w-full space-y-2 rounded-2xl bg-muted/60 p-3">
      <div className="flex items-center justify-between gap-2">
        <div className="flex min-w-0 items-center gap-1.5">
          <Globe className="h-3.5 w-3.5 shrink-0 text-muted-foreground" />
          <span className="truncate text-[11px] font-medium">{t('proxy.title')}</span>
        </div>
        <Switch
          checked={enabled}
          onCheckedChange={onEnabledChange}
          aria-label={t('proxy.enable')}
        />
      </div>

      {enabled && (
        <div className="space-y-1.5">
          <Label htmlFor={inputId} className="text-[11px] text-muted-foreground">
            {t('proxy.urlLabel')}
          </Label>
          <Input
            id={inputId}
            value={url}
            onChange={(e) => onUrlChange(e.target.value)}
            placeholder={existingMasked || t('proxy.urlPlaceholder')}
            className="h-9 rounded-xl text-xs"
            spellCheck={false}
            autoComplete="off"
            autoCapitalize="off"
          />
          <p className="text-[10px] leading-4 text-muted-foreground">
            {existingMasked
              ? t('proxy.keepHint', {url: existingMasked})
              : t('proxy.urlHint')}
          </p>
        </div>
      )}
    </div>
  );
}
