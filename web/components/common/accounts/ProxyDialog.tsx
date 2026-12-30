'use client';

import {useEffect, useState, type ReactNode} from 'react';
import {Globe, Trash2} from 'lucide-react';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from '@/components/animate-ui/radix/dialog';
import {Button} from '@/components/ui/button';
import {ProxyFields} from '@/components/common/accounts/ProxyFields';
import {accountApi, errText} from '@/lib/api';
import {notify} from '@/lib/toast';
import {useT} from '@/lib/i18n/provider';
import type {Account} from '@/lib/types';

/**
 * 单个账号的「代理设置」弹窗。
 *
 * 与扫码添加弹窗里的代理区共用 `ProxyFields`：两处的输入语义、脱敏提示与校验
 * 必须一致，否则会出现「添加时说留空是直连、编辑时说留空是保留」这种自相矛盾。
 *
 * 保存后由后端触发一次上游重载（上游只在启动时扫描 auths/，不重载不生效）。
 * `reload` 无法在这里关闭——用户点「保存」期待的就是立即生效；多次改动会被
 * 上游重载服务合并成一次重启。
 */
export function ProxyDialog({
  account,
  trigger,
  onDone,
}: {
  account: Account;
  trigger: ReactNode;
  /** 保存成功后回调（页面据此刷新列表 / 重新合并上游状态） */
  onDone?: () => void | Promise<void>;
}) {
  const t = useT();
  const [open, setOpen] = useState(false);
  const [enabled, setEnabled] = useState(false);
  const [url, setUrl] = useState('');
  const [busy, setBusy] = useState(false);

  const existingMasked = account.proxy_url_masked || '';

  // 每次打开都以账号当前状态为准，并清空输入框（输入框里永远是「新地址」，
  // 从不回填明文——后端也不发明文）。
  useEffect(() => {
    if (open) {
      setEnabled(account.proxy_enabled === true);
      setUrl('');
    }
  }, [open, account.proxy_enabled]);

  async function submit(clear: boolean) {
    const nextEnabled = clear ? false : enabled;
    const trimmed = url.trim();
    // 无地址却要启用 = 什么都不做（上游判定仍是直连），提前拦下比静默保存好
    if (!clear && nextEnabled && !trimmed && !existingMasked) {
      notify.err(t('proxy.urlRequired'));
      return;
    }
    setBusy(true);
    try {
      // 留空 = 保留现有地址（null）；清除 = ''；否则整条替换
      const payloadUrl = clear ? '' : trimmed || null;
      const res = await accountApi.setProxy(account.file, nextEnabled, payloadUrl);
      // 不用后端的 message：它是中文，非中文界面下会冒出中文（与 `errText` 的
      // 短语表口径不同，提示条不过短语表）。用本地文案根据 changed / reload 拼。
      const detail = !res.changed
        ? ''
        : res.reload_triggered
          ? t('proxy.applying')
          : t('proxy.manualReload');
      notify.ok(clear ? t('proxy.cleared') : t('proxy.saved'), detail || undefined);
      setOpen(false);
      await onDone?.();
    } catch (e) {
      notify.err(errText(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild>{trigger}</DialogTrigger>
      <DialogContent className="max-w-[440px]" showCloseButton>
        <DialogHeader>
          <DialogTitle>{t('proxy.action')}</DialogTitle>
          <DialogDescription>{t('proxy.desc')}</DialogDescription>
        </DialogHeader>

        <div className="space-y-3 px-6 pb-2">
          <div className="flex items-center gap-2 text-xs text-muted-foreground">
            <Globe className="h-3.5 w-3.5 shrink-0" />
            <span className="truncate">
              {account.nickname || t('accounts.unnamed')}
              <span className="ml-1.5 font-mono text-[10px] opacity-70">{account.uid}</span>
            </span>
          </div>

          <ProxyFields
            enabled={enabled}
            onEnabledChange={setEnabled}
            url={url}
            onUrlChange={setUrl}
            existingMasked={existingMasked}
            idPrefix={`proxy-${account.uid}`}
          />

          <p className="text-[10px] leading-4 text-muted-foreground">
            {t('proxy.reload')}
          </p>
        </div>

        <DialogFooter className="flex-row items-center justify-between gap-2 px-6 pb-6 sm:justify-between">
          <Button
            variant="ghost"
            size="sm"
            className="rounded-full text-red-500 hover:text-red-600"
            disabled={busy || (!existingMasked && !enabled)}
            onClick={() => submit(true)}
          >
            <Trash2 className="h-3.5 w-3.5" />
            {t('proxy.clear')}
          </Button>
          <div className="flex gap-2">
            <Button variant="outline" className="rounded-full" disabled={busy} onClick={() => setOpen(false)}>
              {t('common.cancel')}
            </Button>
            <Button className="rounded-full" disabled={busy} onClick={() => submit(false)}>
              {t('proxy.save')}
            </Button>
          </div>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
