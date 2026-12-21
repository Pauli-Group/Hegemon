import type { ButtonHTMLAttributes } from 'react';
import type { WalletRpcTarget } from '../lib/walletRpc';

type Props = ButtonHTMLAttributes<HTMLButtonElement> & {
  access: ReturnType<WalletRpcTarget['access']>;
};

export function WalletActionButton({ access, disabled, ...props }: Props) {
  return <button {...props} disabled={disabled || Boolean(access.blocked)} title={access.blocked ?? props.title} />;
}
