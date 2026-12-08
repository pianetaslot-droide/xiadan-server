// Remote-only cart review bridge. Uses the same storage/product service as Yollgo's cart controller.
(function () {
    'use strict';
    const emit = data => window.webkit.messageHandlers.bridge.postMessage(data);
    const clone = value => JSON.parse(JSON.stringify(value));
    const text = value => String(value == null ? '' : value);
    let applying = false;
    function context() {
        if (!/\/home\/cart\/cart(?:$|[/?])/.test(window.location.hash)) throw Error('请先打开待复核供应商的购物车页面');
        if (window.isTaskRunning && !window.isPaused) throw Error('请先停止正在执行的任务');
        const root = document.querySelector('[ng-app]');
        const injector = window.angular && root && window.angular.element(root).injector();
        if (!injector) throw Error('购物车服务未就绪');
        const storage = injector.get('storageFactory');
        const products = injector.get('productService');
        const shop = storage.shop(storage.shopid());
        if (!shop || !storage.userid() || Number(storage.userid()) < 0 || !shop.id) throw Error('登录或供应商状态无效');
        if (typeof storage.order !== 'function' || typeof products.setOrderCache !== 'function') throw Error('购物车版本不兼容');
        return {storage, products, shop, user: text(storage.userid()), supplier: text(shop.id)};
    }
    function read(ctx) {
        const entries = ctx.storage.order(ctx.supplier);
        if (entries != null && !Array.isArray(entries)) throw Error('购物车格式异常');
        const rows = [], seen = new Set();
        const config = ctx.storage.shopConfig(ctx.supplier) || {};
        for (const entry of entries || []) {
            const p = entry.obj;
            if (!p || p.id == null) throw Error('商品标识缺失');
            const attrs = Array.isArray(p.attributes) && p.attributes.length ? p.attributes : [null];
            for (const attr of attrs) {
                const quantity = Number((attr || p).quantity || 0);
                if (!Number.isFinite(quantity) || quantity < 0) throw Error('数量无效');
                if (quantity === 0) continue;
                if (attr && attr.attrid == null) throw Error('规格标识缺失');
                const id = text(p.id) + ':' + (attr ? text(attr.attrid) : '');
                if (seen.has(id)) throw Error('商品/规格重复'); seen.add(id);
                const barcode = text(p.code).trim();
                if (!barcode) throw Error('商品条码缺失，不能自动复核');
                const name = [p.namees || p.name, p.namecn, attr && (attr.namees || attr.namecn || attr.name)].filter(Boolean).join(' ');
                const quantityStep = config.enableUni === 1 ? 1 : Number(p.packet || 1);
                if (!Number.isFinite(quantityStep) || quantityStep <= 0) throw Error('包装单位无效');
                let image = '';
                // The root scope provides the same URL helper used by home-cart.html.
                try { image = injectorImage(ctx, p); } catch (_) {}
                rows.push({id, product_id: text(p.id), variant_id: attr ? text(attr.attrid) : '', barcode,
                    name, image_url: image, quantity, unit: 'pz', quantity_step: quantityStep,
                    price: Number((attr && attr.price) || p.price || 0)});
            }
        }
        rows.sort((a,b) => a.id < b.id ? -1 : a.id > b.id ? 1 : 0);
        return rows;
    }
    function injectorImage(ctx, p) {
        const helper = window.angular.element(document.querySelector('[ng-app]')).injector().get('helperService');
        return typeof helper.shopImage === 'function' ? helper.shopImage(ctx.supplier, p, 300, 300, 600, 600) : '';
    }
    async function snapshot() {
        const ctx = context(), items = read(ctx);
        const canonical = JSON.stringify({user:ctx.user, supplier:ctx.supplier, items:items.map(i=>[i.id,i.barcode,i.quantity,i.quantity_step,i.price])});
        const bytes = await window.crypto.subtle.digest('SHA-256', new TextEncoder().encode(canonical));
        const hash = Array.from(new Uint8Array(bytes), x => x.toString(16).padStart(2,'0')).join('');
        return {supplier_id:ctx.supplier, supplier_name:text(ctx.shop.name || ctx.shop.shopname || ctx.shop.namecn || ctx.shop.namees || ctx.supplier),
            cart_id:ctx.user + ':' + ctx.supplier, snapshot_hash:hash, items};
    }
    function sameCart(ctx, plan) {
        if (ctx.supplier !== plan.supplier_id || ctx.user + ':' + ctx.supplier !== plan.cart_id) throw Error('供应商或购物车已切换');
    }
    function durableRead(ctx) {
        // Clear only the in-memory cache; storage.order then reloads the persistent cart.
        ctx.storage.cache('order_' + ctx.user + '_' + ctx.supplier, 'clear');
        return read(ctx);
    }
    function updateView(ctx) {
        const injector = window.angular.element(document.querySelector('[ng-app]')).injector();
        const root = injector.get('$rootScope');
        root.$evalAsync(function () {
            const views = document.querySelectorAll('ion-view');
            for (const el of views) {
                const scope = window.angular.element(el).scope();
                if (scope && text(scope.shopid) === ctx.supplier && typeof scope.cartTotal === 'function') {
                    scope.products = ctx.storage.order(ctx.supplier); scope.cartTotal();
                }
            }
        });
    }
    window.capturePurchaseReviewCart = async function () {
        try {
            const result = await snapshot();
            emit(Object.assign({type:'purchase_review_cart'},result));
        } catch(e) { emit({type:'purchase_review_error',msg:e.message}); }
    };
    window.applyPurchaseReviewCart = async function (plan, reconcileOnly) {
        if (applying) { emit({type:'purchase_review_error',msg:'购物车修改正在执行'}); return; }
        applying = true;
        const receipts = [];
        try {
            const ctx = context(); sameCart(ctx, plan);
            if (plan.status !== 'applying' || !plan.execution_id || !Array.isArray(plan.items)) throw Error('执行计划无效');
            if (!reconcileOnly && (await snapshot()).snapshot_hash !== plan.snapshot_hash) throw Error('购物车已改变，未执行修改');
            const work = plan.items.filter(i => i.decision === 'remove' || i.decision === 'change');
            // Validate every line before the first write.
            for (const row of work) {
                const q = Number(row.requested_quantity), step = Number(row.quantity_step || 1);
                if (!Number.isFinite(q) || q < 0 || !Number.isFinite(step) || step <= 0 ||
                    (row.decision === 'remove' ? q !== 0 : q <= 0) || Math.abs(q / step - Math.round(q / step)) > 1e-8) throw Error('复核数量不符合包装单位');
            }
            for (const row of work) {
                if (row.receipt) continue;
                const fresh = context(); sameCart(fresh, plan);
                const now = durableRead(fresh).find(i => i.id === row.id);
                const observed = now ? now.quantity : 0;
                if (reconcileOnly) {
                    receipts.push({item_id:row.id,result:observed===Number(row.requested_quantity)?'verified':'unknown',observed_quantity:observed}); continue;
                }
                if (!now || now.barcode !== row.barcode || now.quantity !== Number(row.quantity)) {
                    receipts.push({item_id:row.id,result:'conflict',observed_quantity:observed}); break;
                }
                const entries = fresh.storage.order(fresh.supplier) || [];
                const entry = entries.find(e => text(e.obj.id) === text(row.product_id));
                if (!entry) throw Error('商品已不存在');
                const product = clone(entry.obj);
                if (row.variant_id) {
                    const attr = (product.attributes || []).find(a => text(a.attrid) === text(row.variant_id));
                    if (!attr) throw Error('规格已改变'); attr.quantity = Number(row.requested_quantity);
                } else product.quantity = Number(row.requested_quantity);
                fresh.products.setOrderCache({product, shopid:fresh.supplier});
                const after = durableRead(fresh).find(i => i.id === row.id);
                const quantity = after ? after.quantity : 0;
                receipts.push({item_id:row.id,result:quantity===Number(row.requested_quantity)?'verified':'unknown',observed_quantity:quantity});
                if (quantity!==Number(row.requested_quantity)) break;
            }
            updateView(ctx);
            emit({type:'purchase_review_apply_result',batch_id:plan.id,execution_id:plan.execution_id,receipts});
        } catch(e) {
            emit({type:'purchase_review_apply_result',batch_id:plan && plan.id,execution_id:plan && plan.execution_id,receipts,error:e.message});
        } finally { applying = false; }
    };
})();
