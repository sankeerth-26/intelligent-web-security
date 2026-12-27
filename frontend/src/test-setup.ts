import { cleanup } from '@testing-library/react'
import { afterEach } from 'vitest'

// jsdom has no modal dialogs. This only makes the content visible to queries.
HTMLDialogElement.prototype.showModal = function showModal() {
  if (this.open) throw new DOMException('Already open', 'InvalidStateError')
  this.setAttribute('open', '')
}

afterEach(() => {
  cleanup()
})
